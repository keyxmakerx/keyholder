//! The lending core as the server uses it: an object-safe face over [`kh_lend::Lender`], so the
//! web app, the agent API and the step-up actions don't depend on which vault backend is behind it,
//! and tests can run against a fake one.
//!
//! [`connect`] builds the real one from the vault settings: the vault client, the seal watcher, the
//! token files and the background sweep.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use kh_core::broker::Destination;
use kh_core::desk::Delivery;
use kh_core::desk::{Finish, Grant};
use kh_core::event::Actor;
use kh_core::id::{
    DeliveryId, FolderLoanId, HostId, IdentityId, KeyId, LoanId, PersonId, RequestId, RootRunId,
    SshVisitId, UseId,
};
use kh_core::root::delivery::DeliveryDoc;
use kh_core::root::folder::FolderDoc;
use kh_core::root::run::RunDoc;
use kh_core::root::ssh::SshKey;
use kh_core::root::ssh::VisitDoc;
use kh_lend::{
    AccessId, AddKey, ApprovalInput, Approved, AuditReport, AuthOutcome, Backend, BrokerAsk,
    Caller, DeliveryAsk, DeliveryOrder, DeliveryRefusal, DeliveryReport, DeliveryView, DrainReport,
    FolderAsk, FolderOrder, FolderRefusal, FolderReport, FolderView, Halt, IdentityKey, KeyFolder,
    KeyRequest, LendError, Lender, LoanView, NewKeyRequest, ProofId, RequestView, RetryInvitation,
    Revocation, RootAsk, RootRefusal, RootResult, RootView, ShutdownReport, Status, Unsaid,
    VisitAsk, VisitReport, VisitView, VisitWork, WhoAmI,
};
use kh_store::WriteTx;
use kh_vault::auditlog::{Batch, Cursor};
use sqlx::SqliteConnection;
use zeroize::Zeroizing;

use crate::auth::stepup::BoxFut;
use crate::events::Store;

type R<'a, T> = BoxFut<'a, Result<T, LendError>>;

/// Everything the server asks of the lending core.
pub trait Lending: Send + Sync + std::fmt::Debug + 'static {
    /// Checks a `kh_` token used from `caller`.
    fn authenticate<'a>(&'a self, token: &'a str, caller: Caller) -> R<'a, AuthOutcome>;
    /// Why lending is stopped, if it is.
    fn halted(&self) -> R<'_, Option<Halt>>;
    /// `GET /api/v1/whoami`.
    fn whoami(&self, identity: IdentityId) -> R<'_, WhoAmI>;
    /// `GET /api/v1/status`.
    fn status(&self, identity: IdentityId) -> R<'_, Status>;
    /// `POST /api/v1/ssh/key`.
    fn set_ssh_key(&self, identity: IdentityId, key: SshKey) -> R<'_, IdentityKey>;
    /// `POST /api/v1/requests/key`.
    fn request_key(&self, identity: IdentityId, req: KeyRequest) -> R<'_, RequestView>;
    /// `POST /api/v1/requests/new`.
    fn request_new_key(&self, identity: IdentityId, req: NewKeyRequest) -> R<'_, RequestView>;
    /// `GET /api/v1/requests/{id}?wait=`.
    fn wait_request(
        &self,
        identity: IdentityId,
        id: RequestId,
        wait: Duration,
    ) -> R<'_, RequestView>;
    /// `DELETE /api/v1/requests/{id}`.
    fn cancel_request(&self, identity: IdentityId, id: RequestId) -> R<'_, RequestView>;
    /// `POST /api/v1/loans/{id}/return`.
    fn return_loan(&self, identity: IdentityId, loan: LoanId) -> R<'_, (LoanView, Revocation)>;
    /// `POST /api/v1/loans/{id}/report`: the key did not work.
    fn report_failure(
        &self,
        identity: IdentityId,
        loan: LoanId,
        note: String,
    ) -> R<'_, (LoanView, Revocation)>;
    /// `POST /api/v1/used/{id}`: what the AI says that it used an access for.
    fn say_used(&self, identity: IdentityId, id: AccessId, points: Vec<String>) -> R<'_, ()>;
    /// The accesses that ended lately and that the AI has said nothing about.
    fn unsaid(&self, identity: IdentityId) -> R<'_, Vec<Unsaid>>;
    /// A person invites one retry of a reported loan. For the loan page.
    fn invite_retry(&self, loan: LoanId, by: PersonId) -> R<'_, RetryInvitation>;
    /// A loan's retry invitation, if it has one. For the loan page.
    fn retry_invitation(&self, loan: LoanId) -> R<'_, Option<RetryInvitation>>;
    /// The fields a passkey signs to approve a request.
    fn approval_fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: RequestId,
        input: &'a ApprovalInput,
    ) -> R<'a, Vec<(&'static str, String)>>;
    /// The approval, inside the step-up's finish transaction.
    fn approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: RequestId,
        by: PersonId,
        input: &'a ApprovalInput,
        proof: &'a ProofId,
    ) -> R<'a, Approved>;
    /// Mints the loan's token once the approval has committed.
    fn issue(&self, loan: LoanId, new_value: Option<Zeroizing<String>>) -> R<'_, LoanView>;
    /// A person declines a request.
    fn decline(&self, id: RequestId, by: PersonId, note: Option<String>) -> R<'_, RequestView>;
    /// A person takes a loan back.
    fn take_back(&self, loan: LoanId, by: PersonId) -> R<'_, (LoanView, Revocation)>;
    /// "Shut it all down".
    fn shut_down(&self, by: Actor) -> R<'_, ShutdownReport>;
    /// The same for one identity. Says whether it was paused now.
    fn shut_down_one(&self, identity: IdentityId, by: PersonId) -> R<'_, bool>;
    /// Lets lending start again after a shut-down, inside the step-up's finish transaction.
    fn reopen_in<'a>(&'a self, tx: &'a mut WriteTx, by: PersonId) -> R<'a, bool>;
    /// Resumes a paused identity, inside the step-up's finish transaction.
    fn resume_identity_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        identity: IdentityId,
        by: PersonId,
    ) -> R<'a, bool>;
    /// Adds a key with its value, from the Keys screen.
    fn add_key(&self, by: PersonId, key: AddKey, value: Zeroizing<String>) -> R<'_, KeyId>;
    /// The fields a passkey signs to replace a key's value.
    fn replace_value_fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        key: KeyId,
    ) -> R<'a, Vec<(&'static str, String)>>;
    /// Replaces a key's value, after the step-up's finish stored `proof`.
    fn replace_value<'a>(
        &'a self,
        key: KeyId,
        by: PersonId,
        proof: &'a ProofId,
        value: Zeroizing<String>,
    ) -> R<'a, ()>;
    /// The fields a passkey signs to set where a key may be sent.
    fn destination_fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        key: KeyId,
        to: &'a Destination,
    ) -> R<'a, Vec<(&'static str, String)>>;
    /// Sets where a key may be sent, inside the step-up's finish transaction.
    fn set_destination_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        key: KeyId,
        by: PersonId,
        to: &'a Destination,
        proof: &'a ProofId,
    ) -> R<'a, ()>;
    /// The fields a passkey signs to move a key to another folder.
    fn move_fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        key: KeyId,
        to: &'a KeyFolder,
    ) -> R<'a, Vec<(&'static str, String)>>;
    /// Moves a key to another folder, inside the step-up's finish transaction.
    fn move_key_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        key: KeyId,
        by: PersonId,
        to: &'a KeyFolder,
        proof: &'a ProofId,
    ) -> R<'a, Vec<LoanId>>;
    /// Revokes the loans that a move ended, after its commit.
    fn moved<'a>(&'a self, loans: &'a [LoanId]) -> R<'a, ()>;
    /// A person lets a paused loan go on.
    fn resume_loan_in<'a>(&'a self, tx: &'a mut WriteTx, loan: LoanId, by: PersonId) -> R<'a, ()>;
    /// Checks and records a request for the broker, and hands over what it needs.
    fn broker_begin<'a>(&'a self, identity: IdentityId, ask: BrokerAsk<'a>) -> R<'a, Grant>;
    /// Records how a brokered request ended.
    fn broker_finish(&self, f: Finish) -> R<'_, ()>;
    /// Whether a running brokered request may go on.
    fn broker_alive(&self, use_id: UseId) -> R<'_, bool>;
    /// A machine's helper passes on what an agent asked to run as root.
    fn root_ask(&self, host: HostId, ask: RootAsk) -> R<'_, RootView>;
    /// A machine's helper refused an agent itself. Always an error, for the agent.
    fn root_refused(&self, host: HostId, refusal: RootRefusal) -> R<'_, RootView>;
    /// Waits for a root request to be decided.
    fn root_wait(&self, host: HostId, id: RootRunId, wait: Duration) -> R<'_, RootView>;
    /// The agent gave up on a root request.
    fn root_cancel(&self, host: HostId, id: RootRunId) -> R<'_, RootView>;
    /// Records that a run is about to start.
    fn root_start(&self, host: HostId, id: RootRunId) -> R<'_, ()>;
    /// Records how a run ended.
    fn root_finish(&self, host: HostId, id: RootRunId, result: RootResult) -> R<'_, ()>;
    /// A person declines a root request.
    fn root_decline(&self, id: RootRunId, by: PersonId) -> R<'_, ()>;
    /// The root request a passkey is about to approve, if it can be.
    fn root_approvable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: RootRunId,
    ) -> R<'a, (RootView, RunDoc)>;
    /// The approval of a run, inside the step-up's finish transaction.
    fn root_approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: RootRunId,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()>;
    /// Wakes the helpers that wait for news.
    fn root_decided(&self);
    /// A machine's helper passes on that an agent asks for a folder.
    fn folder_ask(&self, host: HostId, ask: FolderAsk) -> R<'_, FolderView>;
    /// A machine's helper refused an agent itself. Always an error, for the agent.
    fn folder_refused(&self, host: HostId, refusal: FolderRefusal) -> R<'_, FolderView>;
    /// Waits until a machine has to do something else than `known` about a folder.
    fn folder_wait(
        &self,
        host: HostId,
        id: FolderLoanId,
        known: FolderOrder,
        wait: Duration,
    ) -> R<'_, (FolderView, FolderOrder)>;
    /// The agent gave up on a folder request.
    fn folder_cancel(&self, host: HostId, id: FolderLoanId) -> R<'_, ()>;
    /// Records that a machine is about to open a folder.
    fn folder_start(&self, host: HostId, id: FolderLoanId) -> R<'_, ()>;
    /// Records what a machine did with a folder.
    fn folder_report(&self, host: HostId, id: FolderLoanId, report: FolderReport) -> R<'_, ()>;
    /// A person declines a folder request.
    fn folder_decline(&self, id: FolderLoanId, by: PersonId) -> R<'_, ()>;
    /// A person wants a folder back.
    fn folder_take_back(&self, id: FolderLoanId, by: PersonId) -> R<'_, ()>;
    /// The folder request a passkey is about to approve for this many minutes, if it can be.
    fn folder_approvable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: FolderLoanId,
        minutes: u32,
    ) -> R<'a, (FolderView, FolderDoc)>;
    /// The approval of a folder loan, inside the step-up's finish transaction.
    fn folder_approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: FolderLoanId,
        minutes: u32,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()>;
    /// An AI asks to get into a machine.
    fn visit_ask(&self, identity: IdentityId, ask: VisitAsk) -> R<'_, VisitView>;
    /// Waits until there is something for the AI to do about its request.
    fn visit_wait(&self, identity: IdentityId, id: SshVisitId, wait: Duration) -> R<'_, VisitView>;
    /// The AI's requests and visits that aren't over.
    fn visits(&self, identity: IdentityId) -> R<'_, Vec<VisitView>>;
    /// The AI is done, or gave up.
    fn visit_done(&self, identity: IdentityId, id: SshVisitId) -> R<'_, VisitView>;
    /// Waits until there is something for a machine to do about visits.
    fn visit_work(&self, host: HostId, wait: Duration) -> R<'_, Vec<VisitWork>>;
    /// Takes a machine's visit document.
    fn visit_written(&self, host: HostId, id: SshVisitId, visit: String) -> R<'_, ()>;
    /// A machine refused a request.
    fn visit_refused(&self, host: HostId, id: SshVisitId, rule: String) -> R<'_, ()>;
    /// Records that a machine is about to let an AI in.
    fn visit_start(&self, host: HostId, id: SshVisitId) -> R<'_, ()>;
    /// Records what a machine did with a visit.
    fn visit_report(&self, host: HostId, id: SshVisitId, report: VisitReport) -> R<'_, ()>;
    /// Records programs outside a visit. Whether the owner should hear of it.
    fn visit_stray(&self, host: HostId, account: String, programs_ended: u32) -> R<'_, bool>;
    /// A person declines a request to get in.
    fn visit_decline(&self, id: SshVisitId, by: PersonId) -> R<'_, ()>;
    /// A person wants a visit over.
    fn visit_take_back(&self, id: SshVisitId, by: PersonId) -> R<'_, ()>;
    /// The request that a passkey is about to approve for this many minutes, if it can be.
    fn visit_approvable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: SshVisitId,
        minutes: u32,
    ) -> R<'a, (VisitView, VisitDoc)>;
    /// The approval of a visit, inside the step-up's finish transaction.
    fn visit_approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: SshVisitId,
        minutes: u32,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()>;
    /// Takes a machine's request for a delivery.
    fn delivery_ask(&self, host: HostId, ask: DeliveryAsk) -> R<'_, DeliveryView>;
    /// Records a delivery that the machine refused itself.
    fn delivery_refused(&self, host: HostId, refusal: DeliveryRefusal) -> R<'_, DeliveryView>;
    /// Waits until a delivery is decided.
    fn delivery_wait(
        &self,
        host: HostId,
        id: DeliveryId,
        wait: Duration,
    ) -> R<'_, (DeliveryView, DeliveryOrder)>;
    /// The deliveries that stand on a machine, once there is one to remove or the time is over.
    fn delivery_work(
        &self,
        host: HostId,
        wait: Duration,
    ) -> R<'_, Vec<(DeliveryId, DeliveryOrder)>>;
    /// The agent gave up waiting.
    fn delivery_cancel(&self, host: HostId, id: DeliveryId) -> R<'_, ()>;
    /// What the broker needs for the one fetch of a delivery.
    fn delivery_fetch(&self, host: HostId, id: DeliveryId) -> R<'_, Delivery>;
    /// Records what a machine did with a delivery. Whether the owner should hear of it.
    fn delivery_report(&self, host: HostId, id: DeliveryId, report: DeliveryReport) -> R<'_, bool>;
    /// A person declines a delivery.
    fn delivery_decline(&self, id: DeliveryId, by: PersonId) -> R<'_, ()>;
    /// A person wants a delivered value gone from the machine.
    fn delivery_take_back(&self, id: DeliveryId, by: PersonId) -> R<'_, ()>;
    /// The delivery that a passkey is about to approve, if it can be.
    fn delivery_approvable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: DeliveryId,
    ) -> R<'a, (DeliveryView, DeliveryDoc)>;
    /// Asks the machines to deliver a key's new value where the old one is. How many deliveries that is.
    fn delivery_renew_ask(&self, key: KeyId, by: PersonId) -> R<'_, usize>;
    /// The deliveries of a key's new value that a passkey is about to approve, if all of them can be.
    fn delivery_renewable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        key: KeyId,
        ids: &'a BTreeSet<DeliveryId>,
    ) -> R<'a, Vec<(DeliveryView, DeliveryDoc)>>;
    /// Their approval with one signature, inside the step-up's finish transaction.
    fn delivery_renew_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        key: KeyId,
        ids: &'a BTreeSet<DeliveryId>,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()>;
    /// The approval of a delivery, inside the step-up's finish transaction.
    fn delivery_approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: DeliveryId,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()>;
    /// Expiry and the revocation queue.
    fn sweep(&self) -> R<'_, DrainReport>;
    /// Ends loans left issuing by a crash. Run once at start.
    fn recover_issuing(&self) -> R<'_, u32>;
    /// Where the vault's audit file was read up to.
    fn audit_cursor(&self) -> R<'_, Option<Cursor>>;
    /// Matches new entries of the vault's audit file with what was approved.
    fn match_audit<'a>(&'a self, batch: &'a Batch) -> R<'a, AuditReport>;
    /// The audit file could not be read.
    fn audit_unreadable<'a>(&'a self, why: &'a str) -> R<'a, AuditReport>;
}

impl<B: Backend + std::fmt::Debug> Lending for Lender<B> {
    fn authenticate<'a>(&'a self, token: &'a str, caller: Caller) -> R<'a, AuthOutcome> {
        Box::pin(Lender::authenticate(self, token, caller))
    }
    fn halted(&self) -> R<'_, Option<Halt>> {
        Box::pin(Lender::halted(self))
    }
    fn whoami(&self, identity: IdentityId) -> R<'_, WhoAmI> {
        Box::pin(Lender::whoami(self, identity))
    }
    fn status(&self, identity: IdentityId) -> R<'_, Status> {
        Box::pin(Lender::status(self, identity))
    }
    fn set_ssh_key(&self, identity: IdentityId, key: SshKey) -> R<'_, IdentityKey> {
        Box::pin(Lender::set_ssh_key(self, identity, key))
    }
    fn request_key(&self, identity: IdentityId, req: KeyRequest) -> R<'_, RequestView> {
        Box::pin(Lender::request_key(self, identity, req))
    }
    fn request_new_key(&self, identity: IdentityId, req: NewKeyRequest) -> R<'_, RequestView> {
        Box::pin(Lender::request_new_key(self, identity, req))
    }
    fn wait_request(
        &self,
        identity: IdentityId,
        id: RequestId,
        wait: Duration,
    ) -> R<'_, RequestView> {
        Box::pin(Lender::wait_request(self, identity, id, wait))
    }
    fn cancel_request(&self, identity: IdentityId, id: RequestId) -> R<'_, RequestView> {
        Box::pin(Lender::cancel_request(self, identity, id))
    }
    fn return_loan(&self, identity: IdentityId, loan: LoanId) -> R<'_, (LoanView, Revocation)> {
        Box::pin(Lender::return_loan(self, identity, loan))
    }
    fn report_failure(
        &self,
        identity: IdentityId,
        loan: LoanId,
        note: String,
    ) -> R<'_, (LoanView, Revocation)> {
        Box::pin(async move { Lender::report_failure(self, identity, loan, &note).await })
    }
    fn say_used(&self, identity: IdentityId, id: AccessId, points: Vec<String>) -> R<'_, ()> {
        Box::pin(async move { Lender::say_used(self, identity, id, &points).await })
    }
    fn unsaid(&self, identity: IdentityId) -> R<'_, Vec<Unsaid>> {
        Box::pin(Lender::unsaid(self, identity))
    }
    fn invite_retry(&self, loan: LoanId, by: PersonId) -> R<'_, RetryInvitation> {
        Box::pin(Lender::invite_retry(self, loan, by))
    }
    fn retry_invitation(&self, loan: LoanId) -> R<'_, Option<RetryInvitation>> {
        Box::pin(Lender::retry_invitation(self, loan))
    }
    fn approval_fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: RequestId,
        input: &'a ApprovalInput,
    ) -> R<'a, Vec<(&'static str, String)>> {
        Box::pin(Lender::approval_fields(self, conn, id, input))
    }
    fn approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: RequestId,
        by: PersonId,
        input: &'a ApprovalInput,
        proof: &'a ProofId,
    ) -> R<'a, Approved> {
        Box::pin(Lender::approve_in(self, tx, id, by, input, proof))
    }
    fn issue(&self, loan: LoanId, new_value: Option<Zeroizing<String>>) -> R<'_, LoanView> {
        Box::pin(Lender::issue(self, loan, new_value))
    }
    fn decline(&self, id: RequestId, by: PersonId, note: Option<String>) -> R<'_, RequestView> {
        Box::pin(async move { Lender::decline(self, id, by, note.as_deref()).await })
    }
    fn take_back(&self, loan: LoanId, by: PersonId) -> R<'_, (LoanView, Revocation)> {
        Box::pin(Lender::take_back(self, loan, by))
    }
    fn shut_down(&self, by: Actor) -> R<'_, ShutdownReport> {
        Box::pin(Lender::shut_down(self, by))
    }
    fn shut_down_one(&self, identity: IdentityId, by: PersonId) -> R<'_, bool> {
        Box::pin(Lender::shut_down_one(self, identity, by))
    }
    fn reopen_in<'a>(&'a self, tx: &'a mut WriteTx, by: PersonId) -> R<'a, bool> {
        Box::pin(Lender::reopen_in(self, tx, by))
    }
    fn resume_identity_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        identity: IdentityId,
        by: PersonId,
    ) -> R<'a, bool> {
        Box::pin(Lender::resume_identity_in(self, tx, identity, by))
    }
    fn add_key(&self, by: PersonId, key: AddKey, value: Zeroizing<String>) -> R<'_, KeyId> {
        Box::pin(Lender::add_key(self, by, key, value))
    }
    fn replace_value_fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        key: KeyId,
    ) -> R<'a, Vec<(&'static str, String)>> {
        Box::pin(Lender::replace_value_fields(self, conn, key))
    }
    fn replace_value<'a>(
        &'a self,
        key: KeyId,
        by: PersonId,
        proof: &'a ProofId,
        value: Zeroizing<String>,
    ) -> R<'a, ()> {
        Box::pin(Lender::replace_value(self, key, by, proof, value))
    }
    fn destination_fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        key: KeyId,
        to: &'a Destination,
    ) -> R<'a, Vec<(&'static str, String)>> {
        Box::pin(Lender::destination_fields(self, conn, key, to))
    }
    fn set_destination_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        key: KeyId,
        by: PersonId,
        to: &'a Destination,
        proof: &'a ProofId,
    ) -> R<'a, ()> {
        Box::pin(Lender::set_destination_in(self, tx, key, by, to, proof))
    }
    fn move_fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        key: KeyId,
        to: &'a KeyFolder,
    ) -> R<'a, Vec<(&'static str, String)>> {
        Box::pin(Lender::move_fields(self, conn, key, to))
    }
    fn move_key_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        key: KeyId,
        by: PersonId,
        to: &'a KeyFolder,
        proof: &'a ProofId,
    ) -> R<'a, Vec<LoanId>> {
        Box::pin(Lender::move_key_in(self, tx, key, by, to, proof))
    }
    fn moved<'a>(&'a self, loans: &'a [LoanId]) -> R<'a, ()> {
        Box::pin(Lender::moved(self, loans))
    }
    fn resume_loan_in<'a>(&'a self, tx: &'a mut WriteTx, loan: LoanId, by: PersonId) -> R<'a, ()> {
        Box::pin(Lender::resume_loan_in(self, tx, loan, by))
    }
    fn broker_begin<'a>(&'a self, identity: IdentityId, ask: BrokerAsk<'a>) -> R<'a, Grant> {
        Box::pin(Lender::broker_begin(self, identity, ask))
    }
    fn broker_finish(&self, f: Finish) -> R<'_, ()> {
        Box::pin(Lender::broker_finish(self, f))
    }
    fn broker_alive(&self, use_id: UseId) -> R<'_, bool> {
        Box::pin(Lender::broker_alive(self, use_id))
    }
    fn root_ask(&self, host: HostId, ask: RootAsk) -> R<'_, RootView> {
        Box::pin(Lender::root_ask(self, host, ask))
    }
    fn root_refused(&self, host: HostId, refusal: RootRefusal) -> R<'_, RootView> {
        Box::pin(Lender::root_refused(self, host, refusal))
    }
    fn root_wait(&self, host: HostId, id: RootRunId, wait: Duration) -> R<'_, RootView> {
        Box::pin(Lender::root_wait(self, host, id, wait))
    }
    fn root_cancel(&self, host: HostId, id: RootRunId) -> R<'_, RootView> {
        Box::pin(Lender::root_cancel(self, host, id))
    }
    fn root_start(&self, host: HostId, id: RootRunId) -> R<'_, ()> {
        Box::pin(Lender::root_start(self, host, id))
    }
    fn root_finish(&self, host: HostId, id: RootRunId, result: RootResult) -> R<'_, ()> {
        Box::pin(Lender::root_finish(self, host, id, result))
    }
    fn root_decline(&self, id: RootRunId, by: PersonId) -> R<'_, ()> {
        Box::pin(Lender::root_decline(self, id, by))
    }
    fn root_approvable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: RootRunId,
    ) -> R<'a, (RootView, RunDoc)> {
        Box::pin(Lender::root_approvable(self, conn, id))
    }
    fn root_approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: RootRunId,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()> {
        Box::pin(Lender::root_approve_in(self, tx, id, by, proof_id))
    }
    fn root_decided(&self) {
        Lender::root_decided(self);
    }
    fn folder_ask(&self, host: HostId, ask: FolderAsk) -> R<'_, FolderView> {
        Box::pin(Lender::folder_ask(self, host, ask))
    }
    fn folder_refused(&self, host: HostId, refusal: FolderRefusal) -> R<'_, FolderView> {
        Box::pin(Lender::folder_refused(self, host, refusal))
    }
    fn folder_wait(
        &self,
        host: HostId,
        id: FolderLoanId,
        known: FolderOrder,
        wait: Duration,
    ) -> R<'_, (FolderView, FolderOrder)> {
        Box::pin(Lender::folder_wait(self, host, id, known, wait))
    }
    fn folder_cancel(&self, host: HostId, id: FolderLoanId) -> R<'_, ()> {
        Box::pin(Lender::folder_cancel(self, host, id))
    }
    fn folder_start(&self, host: HostId, id: FolderLoanId) -> R<'_, ()> {
        Box::pin(Lender::folder_start(self, host, id))
    }
    fn folder_report(&self, host: HostId, id: FolderLoanId, report: FolderReport) -> R<'_, ()> {
        Box::pin(Lender::folder_report(self, host, id, report))
    }
    fn folder_decline(&self, id: FolderLoanId, by: PersonId) -> R<'_, ()> {
        Box::pin(Lender::folder_decline(self, id, by))
    }
    fn folder_take_back(&self, id: FolderLoanId, by: PersonId) -> R<'_, ()> {
        Box::pin(Lender::folder_take_back(self, id, by))
    }
    fn folder_approvable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: FolderLoanId,
        minutes: u32,
    ) -> R<'a, (FolderView, FolderDoc)> {
        Box::pin(Lender::folder_approvable(self, conn, id, minutes))
    }
    fn folder_approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: FolderLoanId,
        minutes: u32,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()> {
        Box::pin(Lender::folder_approve_in(
            self, tx, id, minutes, by, proof_id,
        ))
    }
    fn visit_ask(&self, identity: IdentityId, ask: VisitAsk) -> R<'_, VisitView> {
        Box::pin(Lender::visit_ask(self, identity, ask))
    }
    fn visit_wait(&self, identity: IdentityId, id: SshVisitId, wait: Duration) -> R<'_, VisitView> {
        Box::pin(Lender::visit_wait(self, identity, id, wait))
    }
    fn visits(&self, identity: IdentityId) -> R<'_, Vec<VisitView>> {
        Box::pin(Lender::visits(self, identity))
    }
    fn visit_done(&self, identity: IdentityId, id: SshVisitId) -> R<'_, VisitView> {
        Box::pin(Lender::visit_done(self, identity, id))
    }
    fn visit_work(&self, host: HostId, wait: Duration) -> R<'_, Vec<VisitWork>> {
        Box::pin(Lender::visit_work(self, host, wait))
    }
    fn visit_written(&self, host: HostId, id: SshVisitId, visit: String) -> R<'_, ()> {
        Box::pin(Lender::visit_written(self, host, id, visit))
    }
    fn visit_refused(&self, host: HostId, id: SshVisitId, rule: String) -> R<'_, ()> {
        Box::pin(Lender::visit_refused(self, host, id, rule))
    }
    fn visit_start(&self, host: HostId, id: SshVisitId) -> R<'_, ()> {
        Box::pin(Lender::visit_start(self, host, id))
    }
    fn visit_report(&self, host: HostId, id: SshVisitId, report: VisitReport) -> R<'_, ()> {
        Box::pin(Lender::visit_report(self, host, id, report))
    }
    fn visit_stray(&self, host: HostId, account: String, programs_ended: u32) -> R<'_, bool> {
        Box::pin(Lender::visit_stray(self, host, account, programs_ended))
    }
    fn visit_decline(&self, id: SshVisitId, by: PersonId) -> R<'_, ()> {
        Box::pin(Lender::visit_decline(self, id, by))
    }
    fn visit_take_back(&self, id: SshVisitId, by: PersonId) -> R<'_, ()> {
        Box::pin(Lender::visit_take_back(self, id, by))
    }
    fn visit_approvable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: SshVisitId,
        minutes: u32,
    ) -> R<'a, (VisitView, VisitDoc)> {
        Box::pin(Lender::visit_approvable(self, conn, id, minutes))
    }
    fn visit_approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: SshVisitId,
        minutes: u32,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()> {
        Box::pin(Lender::visit_approve_in(
            self, tx, id, minutes, by, proof_id,
        ))
    }
    fn delivery_ask(&self, host: HostId, ask: DeliveryAsk) -> R<'_, DeliveryView> {
        Box::pin(Lender::delivery_ask(self, host, ask))
    }
    fn delivery_refused(&self, host: HostId, refusal: DeliveryRefusal) -> R<'_, DeliveryView> {
        Box::pin(Lender::delivery_refused(self, host, refusal))
    }
    fn delivery_wait(
        &self,
        host: HostId,
        id: DeliveryId,
        wait: Duration,
    ) -> R<'_, (DeliveryView, DeliveryOrder)> {
        Box::pin(Lender::delivery_wait(self, host, id, wait))
    }
    fn delivery_work(
        &self,
        host: HostId,
        wait: Duration,
    ) -> R<'_, Vec<(DeliveryId, DeliveryOrder)>> {
        Box::pin(Lender::delivery_work(self, host, wait))
    }
    fn delivery_cancel(&self, host: HostId, id: DeliveryId) -> R<'_, ()> {
        Box::pin(Lender::delivery_cancel(self, host, id))
    }
    fn delivery_fetch(&self, host: HostId, id: DeliveryId) -> R<'_, Delivery> {
        Box::pin(Lender::delivery_fetch(self, host, id))
    }
    fn delivery_report(&self, host: HostId, id: DeliveryId, report: DeliveryReport) -> R<'_, bool> {
        Box::pin(Lender::delivery_report(self, host, id, report))
    }
    fn delivery_decline(&self, id: DeliveryId, by: PersonId) -> R<'_, ()> {
        Box::pin(Lender::delivery_decline(self, id, by))
    }
    fn delivery_take_back(&self, id: DeliveryId, by: PersonId) -> R<'_, ()> {
        Box::pin(Lender::delivery_take_back(self, id, by))
    }
    fn delivery_approvable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        id: DeliveryId,
    ) -> R<'a, (DeliveryView, DeliveryDoc)> {
        Box::pin(Lender::delivery_approvable(self, conn, id))
    }
    fn delivery_renew_ask(&self, key: KeyId, by: PersonId) -> R<'_, usize> {
        Box::pin(Lender::delivery_renew_ask(self, key, by))
    }
    fn delivery_renewable<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        key: KeyId,
        ids: &'a BTreeSet<DeliveryId>,
    ) -> R<'a, Vec<(DeliveryView, DeliveryDoc)>> {
        Box::pin(Lender::delivery_renewable(self, conn, key, ids))
    }
    fn delivery_renew_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        key: KeyId,
        ids: &'a BTreeSet<DeliveryId>,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()> {
        Box::pin(Lender::delivery_renew_in(self, tx, key, ids, by, proof_id))
    }
    fn delivery_approve_in<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        id: DeliveryId,
        by: PersonId,
        proof_id: &'a str,
    ) -> R<'a, ()> {
        Box::pin(Lender::delivery_approve_in(self, tx, id, by, proof_id))
    }
    fn sweep(&self) -> R<'_, DrainReport> {
        Box::pin(Lender::sweep(self))
    }
    fn recover_issuing(&self) -> R<'_, u32> {
        Box::pin(Lender::recover_issuing(self))
    }
    fn audit_cursor(&self) -> R<'_, Option<Cursor>> {
        Box::pin(Lender::audit_cursor(self))
    }
    fn match_audit<'a>(&'a self, batch: &'a Batch) -> R<'a, AuditReport> {
        Box::pin(Lender::match_audit(self, batch))
    }
    fn audit_unreadable<'a>(&'a self, why: &'a str) -> R<'a, AuditReport> {
        Box::pin(Lender::audit_unreadable(self, why))
    }
}

/// How often expiry and the revocation queue run.
pub const SWEEP_EVERY: Duration = Duration::from_secs(5);
/// How often the seal state is checked.
pub const SEAL_EVERY: Duration = Duration::from_secs(5);

/// Builds the lending core over the real vault, recovers loans left issuing, and starts the
/// sweep. Returns `None` when no vault is configured; `serve()` then refuses to start. (Tests
/// build an `App` without one, and every lending call then answers `503 lending_halted`.)
pub async fn connect(cfg: &crate::config::Config, store: &Store) -> anyhow::Result<Option<Built>> {
    match build(cfg, store)? {
        Some(b) => {
            let lending = start(b.lending).await?;
            // Every move into unsealed runs the sweep at once, so take-backs queued while the vault was away
            // are revoked without waiting for the next tick.
            let sweeper = lending.clone();
            crate::seal::start(
                b.seal.clone(),
                store.clone(),
                cfg.alert_key()?.map(Arc::new),
                Box::new(move || {
                    let sweeper = sweeper.clone();
                    Box::pin(async move {
                        match sweeper.sweep().await {
                            Ok(r) if r.left > 0 => tracing::warn!(
                                left = r.left,
                                "revocations are still queued after the vault unsealed"
                            ),
                            Ok(_) => {}
                            Err(e) => tracing::warn!(error = %e, "the sweep after unseal failed"),
                        }
                    })
                }),
            )?;
            Ok(Some(Built {
                lending,
                seal: b.seal,
                vault: b.vault,
            }))
        }
        None => Ok(None),
    }
}

/// The lending core and the vault's seal state as the watcher last saw it.
#[derive(Debug)]
pub struct Built {
    /// The lending core.
    pub lending: Arc<dyn Lending>,
    /// The seal watcher's latest state, for the UI.
    pub seal: tokio::sync::watch::Receiver<kh_vault::health::SealState>,
    /// The vault client with Keyholder's lending token, for unsealing from the UI.
    pub vault: Arc<kh_vault::VaultClient>,
}

/// Builds the lending core over the real vault without starting anything, for the host
/// commands. `None` when no vault is configured.
pub fn build(cfg: &crate::config::Config, store: &Store) -> anyhow::Result<Option<Built>> {
    let Some(vc) = cfg.vault.as_ref() else {
        return Ok(None);
    };
    let client = Arc::new(kh_vault::VaultClient::new(vc)?);
    let files = kh_vault::tokenfile::TokenFiles::open(
        cfg.data_dir.join("loan-tokens"),
        client.token_file_key(),
    )?;
    let seal = kh_vault::health::watch_seal(client.clone(), SEAL_EVERY);
    let backend = kh_lend::VaultBackend::new(client.clone(), files, seal.clone());
    let lender = Lender::new(
        store.clone(),
        backend,
        kh_lend::SystemClock {
            utc_offset_minutes: cfg.utc_offset_minutes,
        },
        kh_lend::Config {
            own_hosts: cfg.own_hosts().into_iter().map(|(_, h)| h).collect(),
            ..kh_lend::Config::default()
        },
    );
    Ok(Some(Built {
        lending: Arc::new(lender),
        seal,
        vault: client,
    }))
}

/// Recovers loans left issuing and starts the sweep.
pub async fn start(lending: Arc<dyn Lending>) -> anyhow::Result<Arc<dyn Lending>> {
    let lost = lending.recover_issuing().await?;
    if lost > 0 {
        tracing::warn!(
            loans = lost,
            "loans were left issuing by a stop; they were ended as lost"
        );
    }
    let sweeper = lending.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = sweeper.sweep().await {
                tracing::warn!(error = %e, "the lending sweep failed");
            }
        }
    });
    Ok(lending)
}
