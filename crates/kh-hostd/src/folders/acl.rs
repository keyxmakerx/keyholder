//! POSIX access lists, in the form the kernel keeps them, and what a loan does to one.
//!
//! A list with named entries has a mask, the most that anyone but the file's owner and "everyone" can get. The mode's
//! group bits then show the mask, not the group's own rights. So removing a list isn't enough to undo one: the mode
//! has to be written too.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustix::fs::{Mode, XattrFlags};
use rustix::io::Errno;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::io;
use std::os::fd::{AsFd, AsRawFd};

/// Reading, in one entry's rights.
pub const READ: u16 = 4;
/// Writing.
pub const WRITE: u16 = 2;
/// Running, or entering a folder.
pub const EXEC: u16 = 1;

const ACCESS: &str = "system.posix_acl_access";
const DEFAULT: &str = "system.posix_acl_default";
/// The most a list may take. The kernel's own limit for any attribute.
const MAX_BYTES: usize = 64 * 1024;
const VERSION: u32 = 2;
const NO_ID: u32 = u32::MAX;

/// Whom an entry is for. The order is the kernel's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tag {
    Owner = 1,
    User = 2,
    Group = 4,
    NamedGroup = 8,
    Mask = 16,
    Other = 32,
}

/// One access list: always with entries for the owner, the group and everyone, sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acl(Vec<(Tag, u32, u16)>);

impl Acl {
    /// The list that says the same as these permission bits.
    #[must_use]
    pub fn from_mode(mode: u32) -> Self {
        let bits = |shift: u32| u16::try_from((mode >> shift) & 7).unwrap_or(0);
        Self(vec![
            (Tag::Owner, NO_ID, bits(6)),
            (Tag::Group, NO_ID, bits(3)),
            (Tag::Other, NO_ID, bits(0)),
        ])
    }

    /// Reads the kernel's form. `None` if it isn't one that the kernel would take.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let (version, rest) = bytes.split_first_chunk::<4>()?;
        if u32::from_le_bytes(*version) != VERSION || rest.len() % 8 != 0 {
            return None;
        }
        let mut all = Vec::with_capacity(rest.len() / 8);
        for e in rest.chunks_exact(8) {
            let tag = match u16::from_le_bytes([e[0], e[1]]) {
                1 => Tag::Owner,
                2 => Tag::User,
                4 => Tag::Group,
                8 => Tag::NamedGroup,
                16 => Tag::Mask,
                32 => Tag::Other,
                _ => return None,
            };
            let perm = u16::from_le_bytes([e[2], e[3]]);
            let named = matches!(tag, Tag::User | Tag::NamedGroup);
            let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
            if perm > 7 || (named && id == NO_ID) {
                return None;
            }
            all.push((tag, if named { id } else { NO_ID }, perm));
        }
        all.sort_unstable();
        let one = |t| all.iter().filter(|e| e.0 == t).count();
        let named = one(Tag::User) + one(Tag::NamedGroup) > 0;
        let masks = one(Tag::Mask);
        let twice = all.windows(2).any(|w| (w[0].0, w[0].1) == (w[1].0, w[1].1));
        let sound = [Tag::Owner, Tag::Group, Tag::Other].map(one) == [1; 3]
            && masks <= 1
            && (masks == 1 || !named)
            && !twice;
        sound.then_some(Self(all))
    }

    /// The kernel's form.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = VERSION.to_le_bytes().to_vec();
        for (tag, id, perm) in &self.0 {
            out.extend((*tag as u16).to_le_bytes());
            out.extend(perm.to_le_bytes());
            out.extend(id.to_le_bytes());
        }
        out
    }

    fn get(&self, tag: Tag) -> Option<u16> {
        self.0.iter().find(|e| e.0 == tag).map(|e| e.2)
    }

    /// What the owner may do.
    #[must_use]
    pub fn owner(&self) -> u16 {
        self.get(Tag::Owner).unwrap_or(0)
    }

    /// The nine permission bits a file with this list shows.
    #[must_use]
    pub fn mode(&self) -> u32 {
        let group = self.get(Tag::Mask).or_else(|| self.get(Tag::Group));
        u32::from(self.owner()) << 6
            | u32::from(group.unwrap_or(0)) << 3
            | u32::from(self.get(Tag::Other).unwrap_or(0))
    }

    /// Whether it says no more than the permission bits can.
    #[must_use]
    pub fn is_plain(&self) -> bool {
        self.0.len() == 3
    }

    /// Whether it names this account.
    #[must_use]
    pub fn names(&self, uid: u32) -> bool {
        self.0.iter().any(|e| (e.0, e.1) == (Tag::User, uid))
    }

    /// Lowers every entry to what the mask lets it do, and drops the mask. After this a new, wider mask gives nobody
    /// more than before.
    fn settle(&mut self) {
        let mask = self.get(Tag::Mask).unwrap_or(7);
        self.0.retain(|e| e.0 != Tag::Mask);
        for e in &mut self.0 {
            if matches!(e.0, Tag::User | Tag::Group | Tag::NamedGroup) {
                e.2 &= mask;
            }
        }
    }

    /// Adds the smallest mask that holds nobody down, if one is needed.
    fn remask(&mut self) {
        if !self.is_plain() {
            let mask = self
                .0
                .iter()
                .filter(|e| matches!(e.0, Tag::User | Tag::Group | Tag::NamedGroup))
                .fold(0, |m, e| m | e.2);
            self.0.push((Tag::Mask, NO_ID, mask));
        }
        self.0.sort_unstable();
    }

    /// The same with exactly these rights for one account, and nobody else getting more than before.
    #[must_use]
    pub fn with_user(mut self, uid: u32, perm: u16) -> Self {
        self.settle();
        self.0.retain(|e| (e.0, e.1) != (Tag::User, uid));
        self.0.push((Tag::User, uid, perm & 7));
        self.remask();
        self
    }

    /// The same without any entry for these accounts.
    #[must_use]
    pub fn without_users(mut self, uids: &[u32]) -> Self {
        self.settle();
        self.0
            .retain(|e| !(e.0 == Tag::User && uids.contains(&e.1)));
        self.remask();
        self
    }

    /// For a folder's own entries, the ones its new files get: the owner everything, the group as here, and everyone
    /// without writing.
    #[must_use]
    pub fn for_new_files(mut self) -> Self {
        self.settle();
        self.0
            .retain(|e| matches!(e.0, Tag::Owner | Tag::Group | Tag::Other));
        for e in &mut self.0 {
            match e.0 {
                Tag::Owner => e.2 = 7,
                Tag::Other => e.2 &= !WRITE,
                _ => {}
            }
        }
        self
    }

    /// What an account in these groups may do with a file that belongs to `owner` and `group`, as the kernel decides
    /// it.
    #[must_use]
    pub fn allows(&self, uid: u32, gids: &[u32], owner: u32, group: u32) -> u16 {
        if uid == owner {
            return self.owner();
        }
        let mask = self.get(Tag::Mask).unwrap_or(7);
        if let Some(e) = self.0.iter().find(|e| (e.0, e.1) == (Tag::User, uid)) {
            return e.2 & mask;
        }
        let mut any = false;
        let mut may = 0;
        for (tag, id, perm) in &self.0 {
            let mine = match tag {
                Tag::Group => gids.contains(&group),
                Tag::NamedGroup => gids.contains(id),
                _ => false,
            };
            if mine {
                any = true;
                may |= perm & mask;
            }
        }
        if any {
            may
        } else {
            self.get(Tag::Other).unwrap_or(0)
        }
    }
}

impl Serialize for Acl {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(self.bytes()))
    }
}

impl<'de> Deserialize<'de> for Acl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD
            .decode(text)
            .ok()
            .and_then(|b| Self::parse(&b))
            .ok_or_else(|| de::Error::custom("not an access list"))
    }
}

/// Who may do what with one file or folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rights {
    /// The permission bits, with setuid, setgid and sticky.
    pub mode: u32,
    /// Its list, if it has one.
    pub access: Option<Acl>,
    /// For a folder, the list that new files in it get.
    pub default: Option<Acl>,
}

fn proc_path(fd: impl AsFd) -> String {
    format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd())
}

/// Reads one extended attribute of the file behind a handle that was opened without reading it.
pub(crate) fn attribute(fd: impl AsFd, name: &str) -> io::Result<Option<Vec<u8>>> {
    let path = proc_path(fd);
    loop {
        let len = match rustix::fs::getxattr_query(&path, name) {
            Err(Errno::NODATA) => return Ok(None),
            r => r?,
        };
        let mut buf = vec![0; len.max(1)];
        match rustix::fs::getxattr(&path, name, &mut buf[..]) {
            Ok(n) => {
                buf.truncate(n);
                return Ok(Some(buf));
            }
            Err(Errno::NODATA) => return Ok(None),
            // It grew meanwhile.
            Err(Errno::RANGE) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

impl Rights {
    /// Reads them through a handle. Not for links, which have none.
    ///
    /// # Errors
    ///
    /// They can't be read, for instance because the file system has no access lists.
    pub fn read(fd: impl AsFd, mode: u32, folder: bool) -> io::Result<Self> {
        let list = |name| -> io::Result<Option<Acl>> {
            attribute(fd.as_fd(), name)?
                .map(|b| Acl::parse(&b).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData)))
                .transpose()
        };
        Ok(Self {
            mode: mode & 0o7777,
            access: list(ACCESS)?,
            default: if folder { list(DEFAULT)? } else { None },
        })
    }

    /// Its list, or the one its permission bits amount to.
    #[must_use]
    pub fn list(&self) -> Acl {
        self.access
            .clone()
            .unwrap_or_else(|| Acl::from_mode(self.mode))
    }

    /// Whether an entry names this account.
    #[must_use]
    pub fn names(&self, uid: u32) -> bool {
        [&self.access, &self.default]
            .into_iter()
            .flatten()
            .any(|a| a.names(uid))
    }

    fn with_list(mode: u32, list: Acl) -> (u32, Option<Acl>) {
        let mode = (mode & !0o777) | list.mode();
        (mode, (!list.is_plain()).then_some(list))
    }

    /// These rights with the loan's entries: `perm` for the account, and for a folder the entries that new files get,
    /// which name the folder's owner too if the account may write.
    #[must_use]
    pub fn lent(&self, uid: u32, perm: u16, folder: bool, owner: u32) -> Self {
        let list = self.list();
        let default = folder.then(|| {
            let d = self
                .default
                .clone()
                .unwrap_or_else(|| list.clone().for_new_files());
            let d = if perm & WRITE != 0 {
                d.with_user(owner, 7)
            } else {
                d
            };
            d.with_user(uid, perm)
        });
        let (mode, access) = Self::with_list(self.mode, list.with_user(uid, perm));
        Self {
            mode,
            access,
            default,
        }
    }

    /// These rights without any entry for these accounts.
    #[must_use]
    pub fn without(&self, uids: &[u32]) -> Self {
        let (mode, access) = Self::with_list(self.mode, self.list().without_users(uids));
        Self {
            mode,
            access,
            default: self.default.clone().map(|d| d.without_users(uids)),
        }
    }

    /// Writes them through a handle.
    ///
    /// # Errors
    ///
    /// They can't be written. Some may have been.
    pub fn write(&self, fd: impl AsFd, folder: bool) -> io::Result<()> {
        let path = proc_path(fd);
        let mode = Mode::from_raw_mode(self.mode);
        let list = |name, list: &Option<Acl>| -> io::Result<()> {
            let r = match list {
                Some(a) => rustix::fs::setxattr(&path, name, &a.bytes(), XattrFlags::empty()),
                None => rustix::fs::removexattr(&path, name),
            };
            match r {
                Err(Errno::NODATA) => Ok(()),
                r => Ok(r?),
            }
        };
        if folder {
            list(DEFAULT, &self.default)?;
        }
        if self.access.is_some() {
            list(ACCESS, &self.access)?;
            rustix::fs::chmod(&path, mode)?;
        } else {
            // The mode first: with a list it sets the mask, which stays behind as the group's rights.
            rustix::fs::chmod(&path, mode)?;
            list(ACCESS, &self.access)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const AI: u32 = 1001;

    fn rights(mode: u32) -> Rights {
        Rights {
            mode,
            access: None,
            default: None,
        }
    }

    #[test]
    fn a_loan_gives_only_the_account_more() {
        for mode in 0..=0o777 {
            for perm in 0..=7 {
                let before = rights(mode);
                let after = before.lent(AI, perm, true, 1000);
                let list = after.list();
                assert_eq!(list.allows(AI, &[5], 1000, 100), perm);
                for (uid, gid) in [(1000, 100), (7, 100), (7, 8)] {
                    assert_eq!(
                        list.allows(uid, &[gid], 1000, 100),
                        before.list().allows(uid, &[gid], 1000, 100)
                    );
                }
                assert_eq!(Acl::parse(&list.bytes()), Some(list));
                let back = after.without(&[AI, 1000]);
                assert_eq!((back.mode, &back.access), (mode, &None));
            }
        }
    }

    #[test]
    fn an_old_mask_still_holds_after_the_loan_raised_it() {
        // user:7:rwx and group::rwx, held down to r-- by the mask.
        let old = Rights {
            mode: 0o640,
            access: Some(Acl(vec![
                (Tag::Owner, NO_ID, 6),
                (Tag::User, 7, 7),
                (Tag::Group, NO_ID, 7),
                (Tag::Mask, NO_ID, 4),
                (Tag::Other, NO_ID, 0),
            ])),
            default: None,
        };
        let lent = old.lent(AI, 6, false, 1000).list();
        assert_eq!(lent.allows(AI, &[], 1000, 100), 6);
        assert_eq!(lent.allows(7, &[], 1000, 100), 4);
        assert_eq!(lent.allows(8, &[100], 1000, 100), 4);
    }

    #[test]
    fn nothing_for_the_account_beats_everyone_and_groups() {
        let list = rights(0o666).lent(AI, 0, false, 1000).list();
        assert_eq!(list.allows(AI, &[100], 1000, 100), 0);
    }

    #[test]
    fn only_lists_that_the_kernel_would_take_are_read() {
        let good = rights(0o755).lent(AI, 5, false, 1000).list().bytes();
        assert!(Acl::parse(&good).is_some());
        for cut in 0..good.len() {
            assert_eq!(Acl::parse(&good[..cut]), None, "{cut}");
        }
        let with = |extra: &[u8]| [good.as_slice(), extra].concat();
        // A second entry for the same account, an unknown tag, more than three bits.
        for (tag, perm, id) in [(2u16, 5u16, AI), (3, 5, 9), (2, 8, 9), (2, 5, NO_ID)] {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend(perm.to_le_bytes());
            e.extend(id.to_le_bytes());
            assert_eq!(Acl::parse(&with(&e)), None, "{tag} {perm} {id}");
        }
    }
}
