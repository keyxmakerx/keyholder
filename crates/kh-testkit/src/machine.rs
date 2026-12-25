//! A stand-in for `kh-hostd` on one machine: it enrols with a code and speaks the host API.

use anyhow::{Context as _, bail};
use kh_core::id::{DeliveryId, FolderLoanId, IdentityId, KeyId, RootRunId, SshVisitId};
use kh_core::root::delivery::{DELIVERY_VERSION, DeliveryDoc, ServiceFact, ServiceFile};
use kh_core::root::folder::{FOLDER_VERSION, FolderDoc, Listed};
use kh_core::root::policy::{ONE_OFF, Section};
use kh_core::root::run::{FileFact, ProgramFact, RUN_VERSION, RunDoc, plan_one_off, plan_task};
use kh_core::root::ssh::{VISIT_VERSION, VisitDoc};
use kh_proof::enrol::{Answer, Code};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

use super::{Agent, Resp, random, sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> anyhow::Result<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        bail!("not hex");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}

/// An enrolled machine.
#[derive(Debug)]
pub struct Machine {
    /// Calls the host API with the machine's token.
    pub api: Agent,
    /// What Keyholder told it.
    pub answer: Answer,
    /// Its token.
    pub token: String,
}

impl Machine {
    /// Sends the first message for `code` with a proof by `code`, and returns the raw answer.
    ///
    /// # Errors
    ///
    /// The request failed, or the code is not one.
    pub async fn hello(base: &Url, code: &str) -> anyhow::Result<(Code, [u8; 32], Resp)> {
        let code = Code::parse(code).context("not a code")?;
        let r: [u8; 32] = random();
        let body = json!({ "random": hex(&r), "proof": hex(&code.hello(&r)) });
        let resp = Agent::new(base.clone(), "")?
            .post("/api/v1/root/enrol", &body)
            .await?;
        Ok((code, r, resp))
    }

    /// Enrols with the one-time code an owner was shown.
    ///
    /// # Errors
    ///
    /// Keyholder refused, or its answer isn't proven by the code.
    pub async fn enrol(base: &Url, code: &str) -> anyhow::Result<Self> {
        let (code, r, resp) = Self::hello(base, code).await?;
        let v = resp.ok_json()?;
        let text = v["answer"].as_str().context("no answer")?;
        let proof = unhex(v["proof"].as_str().context("no proof")?)?;
        if !code.check_answer(&r, text, &proof) {
            bail!("the answer is not proven by the code");
        }
        let answer: Answer = serde_json::from_str(text)?;
        let server: [u8; 32] = unhex(&answer.server_random)?
            .try_into()
            .ok()
            .context("bad random number")?;
        let token = code.host_token(&r, &server).to_string();
        Ok(Self {
            api: Agent::new(base.clone(), &token)?,
            answer,
            token,
        })
    }

    /// This machine's section of the newest policy, as Keyholder sends it.
    ///
    /// # Errors
    ///
    /// The call failed or there is no policy.
    pub async fn section(&self) -> anyhow::Result<Section> {
        let v = self.api.get("/api/v1/root/policy").await?.ok_json()?;
        let text = v["policy"]["section"].as_str().context("no section")?;
        Ok(Section::parse(text)?)
    }

    /// Writes the document for a task, or for a one-off command when `task` is `one-off` and `command` is given.
    ///
    /// # Errors
    ///
    /// The section refuses it.
    pub fn document(
        &self,
        section: &Section,
        account: &str,
        task: &str,
        command: &[&str],
        inputs: &[(&str, &str)],
        files: &BTreeMap<String, String>,
    ) -> anyhow::Result<RunDoc> {
        let id = RootRunId::from_parts(u64::try_from(kh_now())?, random()).context("no id")?;
        let names: Vec<&str> = files.keys().map(String::as_str).collect();
        let inputs: BTreeMap<String, String> = inputs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let plan = if task == ONE_OFF {
            let (program, args) = command.split_first().context("no command")?;
            let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            plan_one_off(section, id, account, program, &args, &names)?
        } else {
            plan_task(section, id, account, task, &inputs, &names)?
        };
        Ok(RunDoc {
            v: RUN_VERSION,
            id,
            host: self.answer.host,
            nonce: hex(&random::<32>()),
            account: account.to_owned(),
            uid: 1001,
            identity: plan.identity,
            serial: section.serial,
            task: task.to_owned(),
            inputs,
            program: ProgramFact {
                asked: plan.program.clone(),
                path: plan.program,
                sha256: hex(&sha256(b"the program")),
                interpreter: None,
            },
            args: plan.args,
            dir: plan.dir,
            env: plan.env,
            files: files
                .iter()
                .map(|(k, v)| {
                    let fact = FileFact {
                        size: v.len() as u64,
                        sha256: hex(&sha256(v.as_bytes())),
                    };
                    (k.clone(), fact)
                })
                .collect(),
            timeout_secs: plan.timeout_secs,
        })
    }

    /// Writes the document for an hour's write access to `path`, which `account` is allowed to ask for.
    ///
    /// # Errors
    ///
    /// The section doesn't have the account.
    pub fn folder(
        &self,
        section: &Section,
        account: &str,
        path: &str,
    ) -> anyhow::Result<FolderDoc> {
        let grant = section.accounts.get(account).context("no such account")?;
        Ok(FolderDoc {
            v: FOLDER_VERSION,
            id: FolderLoanId::from_parts(u64::try_from(kh_now())?, random()).context("no id")?,
            host: self.answer.host,
            nonce: hex(&random::<32>()),
            account: account.to_owned(),
            uid: 1001,
            identity: grant.identity,
            serial: section.serial,
            path: path.to_owned(),
            dev: 1,
            inode: 2,
            owner: "sam".to_owned(),
            write: true,
            minutes: 60,
            files: 0,
            folders: 0,
            bytes: 0,
            largest: Vec::new(),
            left_out: Listed::default(),
            included: BTreeSet::new(),
            git: false,
            starts_programs: Listed::default(),
            already_open: false,
        })
    }

    /// The document for the delivery that the rules call `name`, sealed to `seal_to`, as a helper would write it.
    ///
    /// # Errors
    ///
    /// The section doesn't have the account or the delivery.
    pub fn delivery(
        &self,
        section: &Section,
        account: &str,
        name: &str,
        seal_to: &[u8; 32],
    ) -> anyhow::Result<DeliveryDoc> {
        let grant = section.accounts.get(account).context("no such account")?;
        let rule = section.deliveries.get(name).context("no such delivery")?;
        let found = |path: &str| ServiceFile {
            path: path.to_owned(),
            owner: 0,
            sha256: hex(&sha256(path.as_bytes())),
        };
        Ok(DeliveryDoc {
            v: DELIVERY_VERSION,
            id: DeliveryId::from_parts(u64::try_from(kh_now())?, random()).context("no id")?,
            host: self.answer.host,
            nonce: hex(&random::<32>()),
            account: account.to_owned(),
            uid: 1001,
            identity: grant.identity,
            serial: section.serial,
            delivery: name.to_owned(),
            rule: rule.clone(),
            service: ServiceFact {
                user: "www-data".to_owned(),
                uid: 33,
                groups: ["www-data".to_owned()].into(),
                unit: vec![found("/etc/systemd/system/site.service")],
                programs: vec![found("/usr/bin/site")],
                ports: BTreeSet::new(),
            },
            encrypted: true,
            seal_to: hex(seal_to),
        })
    }

    /// The document for a visit over SSH, as a helper would write it for `account` with the pinned key.
    ///
    /// # Errors
    ///
    /// The section doesn't let anyone in there.
    pub fn visit(
        &self,
        section: &Section,
        id: SshVisitId,
        account: &str,
        minutes: u32,
    ) -> anyhow::Result<VisitDoc> {
        let grant = section.accounts.get(account).context("no such account")?;
        let rule = grant.ssh.as_ref().context("no visits there")?;
        Ok(VisitDoc {
            v: VISIT_VERSION,
            id,
            host: self.answer.host,
            nonce: hex(&random::<32>()),
            account: account.to_owned(),
            uid: 1002,
            identity: grant.identity,
            serial: section.serial,
            key: rule.key().context("no key")?.fingerprint(),
            from: rule.from.clone(),
            minutes,
        })
    }

    /// Passes a request on to Keyholder.
    ///
    /// # Errors
    ///
    /// The request failed (any status is an answer).
    pub async fn ask(
        &self,
        doc: &RunDoc,
        reason: &str,
        files: &BTreeMap<String, String>,
    ) -> anyhow::Result<Resp> {
        let body = json!({ "run": doc.text(), "reason": reason, "files": files });
        self.api.post("/api/v1/root/requests", &body).await
    }

    /// Says how recording stands there, as a helper does every minute and before each run.
    ///
    /// # Errors
    ///
    /// The request failed.
    pub async fn report(&self, recording: &str) -> anyhow::Result<Resp> {
        let body = json!({ "accepted_serial": 1, "low_disk": false, "recording": recording });
        self.api.post("/api/v1/root/report", &body).await
    }

    /// Reports a run that ended by itself with `code`.
    ///
    /// # Errors
    ///
    /// The request failed.
    pub async fn exited(&self, id: &str, code: u8, output: &[u8]) -> anyhow::Result<Resp> {
        let body = json!({
            "outcome": "exited", "exit_code": code, "duration_ms": 12,
            "output_bytes": output.len(), "output_sha256": hex(&sha256(output)),
        });
        self.api
            .post(&format!("/api/v1/root/requests/{id}/result"), &body)
            .await
    }

    /// Whether Keyholder still accepts this machine.
    ///
    /// # Errors
    ///
    /// The request failed.
    pub async fn accepted(&self) -> anyhow::Result<bool> {
        let r = self
            .api
            .call(Method::GET, "/api/v1/root/policy", None)
            .await?;
        Ok(r.status != StatusCode::UNAUTHORIZED)
    }
}

fn kh_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

/// Rules for one machine as the owner sends them: `agent` may ask for the task `restart`, for folders
/// under `/srv/projects` and, if `one_off`, for one-off commands.
#[must_use]
pub fn rules(identity: IdentityId, one_off: bool) -> Value {
    json!({
        "accounts": { "agent": { "identity": identity.to_string(), "tasks": ["restart", "install-conf"], "one_off": one_off,
            "folders": { "/srv/projects": { "write": true, "max_minutes": 120 } } } },
        "tasks": {
            "restart": {
                "title": "Restart a website", "program": "/usr/bin/systemctl", "args": ["restart", "{unit}"],
                "inputs": { "unit": { "type": "choice", "values": ["nginx.service", "site.service"] } },
                "timeout_secs": 60,
            },
            "install-conf": {
                "title": "Install the app's settings", "program": "/usr/bin/install",
                "args": ["-m", "644", "{conf}", "/etc/app/app.conf"],
                "inputs": { "conf": { "type": "file" } }, "timeout_secs": 60,
            },
        },
        "alarms": [],
    })
}

/// The same rules, and `visitor` may be visited over SSH with this key.
#[must_use]
pub fn rules_with_ssh(identity: IdentityId, one_off: bool, key: &str) -> Value {
    let mut r = rules(identity, one_off);
    r["accounts"]["visitor"] = json!({
        "identity": identity.to_string(), "ssh": { "key": key, "max_minutes": 60 },
    });
    r
}

/// These rules, and `agent` may ask for the delivery `site-db`, which takes this key to `site.service`.
#[must_use]
pub fn with_delivery(mut rules: Value, key: KeyId) -> Value {
    rules["accounts"]["agent"]["deliveries"] = json!(["site-db"]);
    rules["deliveries"] = json!({ "site-db": {
        "key": key, "key_name": "db-password", "service": "site.service",
        "to": { "as": "credential", "name": "db_password" }, "restart": true,
    } });
    rules
}
