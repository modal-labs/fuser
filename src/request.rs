//! Filesystem operation request
//!
//! A request represents information about a filesystem operation the kernel driver wants us to
//! perform.
//!
//! TODO: This module is meant to go away soon in favor of `ll::Request`.

use std::convert::TryFrom;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;

use log::debug;
use log::error;

use crate::FileHandle;
use crate::Filesystem;
use crate::FilesystemMapping;
use crate::INodeNo;
use crate::OpenFlags;
use crate::PollNotifier;
use crate::RenameFlags;
use crate::Request;
use crate::forget_one::ForgetOne;
use crate::ll;
use crate::ll::Errno;
use crate::ll::ResponseData;
use crate::ll::ResponseErrno;
use crate::ll::fuse_abi::fuse_opcode;
use crate::ll::request::RequestError;
use crate::reply::Reply;
use crate::reply::ReplyContext;
use crate::reply::ReplyDirectory;
use crate::reply::ReplyDirectoryPlus;
use crate::reply::ReplyEmpty;
use crate::reply::ReplyRaw;
use crate::reply::ReplySender;
use crate::session::DispatchContext;
use crate::session::SessionACL;

/// Optional session translation for custom transports. IDs passed to these
/// methods are client IDs unless otherwise noted.
pub trait SessionMapping: std::fmt::Debug + Send + Sync + 'static {
    /// Resolve a client inode for dispatch.
    fn inode(&self, ino: INodeNo) -> INodeNo;
    /// Translate a filesystem node ID for entry replies. This leaves st_ino alone.
    fn client_inode(&self, local: INodeNo) -> INodeNo;
    /// Resolve a client handle, retiring it on release.
    fn handle(&self, ino: INodeNo, fh: FileHandle, release: bool) -> Result<FileHandle, Errno>;
    /// Drop client lookup references.
    fn forget(&self, ino: INodeNo, count: u64);
    /// Record a lookup, creation, or directory-plus entry.
    fn entry(&self, parent: INodeNo, name: &OsStr, node: INodeNo);
    /// Map the filesystem handle for a successful open or create reply.
    fn opened(
        &self,
        req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        directory: bool,
        fh: FileHandle,
    ) -> FileHandle;
}

/// A parsed FUSE request paired with the transport its reply goes back on.
///
/// Construct one from raw request bytes to drive a [`Filesystem`] over a
/// transport of your own; see [`DispatchContext`].
#[derive(Debug)]
pub struct RequestWithSender<'a> {
    /// Transport the reply is sent on
    sender: ReplySender,
    /// Parsed request
    pub(crate) request: ll::AnyRequest<'a>,
    mapping: FilesystemMapping,
    session: Option<Arc<dyn SessionMapping>>,
}

impl<'a> RequestWithSender<'a> {
    /// Create a new request from the given data
    ///
    /// Returns `None` if the bytes are not a well-formed FUSE request.
    pub fn new(sender: ReplySender, data: &'a [u8]) -> Option<RequestWithSender<'a>> {
        let request = match ll::AnyRequest::try_from(data) {
            Ok(request) => request,
            Err(err) => {
                error!("{err}");
                return None;
            }
        };

        Some(Self {
            sender,
            request,
            mapping: FilesystemMapping::default(),
            session: None,
        })
    }

    /// Translate identifiers between the client and filesystem for this request.
    ///
    /// Attribute replies own a copy of the mapping and may outlive the request.
    /// Session ACL checks still use the original client credentials.
    pub fn with_mapping(mut self, mapping: FilesystemMapping) -> Self {
        self.mapping = mapping;
        self
    }

    /// Translate session identifiers and observe successful replies.
    pub fn with_session(mut self, session: Arc<dyn SessionMapping>) -> Self {
        self.session = Some(session);
        self
    }

    fn tracked_sender(
        &self,
        name: Option<&OsStr>,
        flags: OpenFlags,
        directory: bool,
    ) -> ReplySender {
        let mut sender = self.sender.clone();
        if let Some(session) = &self.session {
            sender.1 = Some(Arc::new(ReplyContext {
                session: session.clone(),
                node: self.request.nodeid(),
                name: name.map(OsStr::to_owned),
                request: Request::from_header(self.request.header(), self.mapping),
                flags,
                directory,
            }));
        }
        sender
    }

    fn tracked<T: Reply>(&self, name: Option<&OsStr>, flags: OpenFlags, directory: bool) -> T {
        T::new(
            self.request.unique(),
            self.tracked_sender(name, flags, directory),
        )
        .with_mapping(self.mapping)
    }

    /// Whether this request ends the FUSE session.
    ///
    /// Transports can record teardown before dispatch acknowledges the request.
    pub fn is_destroy(&self) -> bool {
        self.request.header().opcode == fuse_opcode::FUSE_DESTROY as u32
    }

    /// Whether this request begins a FUSE session.
    ///
    /// Transports route it to the handshake, which needs exclusive access to
    /// the filesystem, instead of dispatching it.
    pub fn is_init(&self) -> bool {
        matches!(self.request.operation(), Ok(ll::Operation::Init(_)))
    }

    /// Dispatch request to the given filesystem.
    /// This calls the appropriate filesystem operation method for the
    /// request and sends back the returned reply to the kernel
    ///
    /// Acknowledges FUSE_DESTROY without calling [`Filesystem::destroy`]. `Session`
    /// calls it once its event loops exit; custom transports must call it themselves.
    pub fn dispatch<FS: Filesystem>(&self, se: &DispatchContext<'_, FS>) {
        debug!("{} thread={}", self.request, se.thread_name);
        if self.is_destroy() {
            self.reply::<ReplyEmpty>().ok();
            return;
        }
        match self.dispatch_req(se) {
            Ok(Some(resp)) => self.reply::<ReplyRaw>().send_ll(&resp),
            Ok(None) => {}
            Err(errno) => self.reply::<ReplyRaw>().send_ll(&ResponseErrno(errno)),
        }
    }

    fn dispatch_req<FS: Filesystem>(
        &self,
        se: &DispatchContext<'_, FS>,
    ) -> Result<Option<ResponseData>, Errno> {
        let op = self.request.operation().map_err(|error| match error {
            RequestError::PayloadSizeMismatch => Errno::EINVAL,
            _ => Errno::ENOSYS,
        })?;
        // Implement allow_root & access check for auto_unmount
        if (se.allowed == SessionACL::RootAndOwner
            && self.request.uid() != se.session_owner
            && !self.request.uid().is_root())
            || (se.allowed == SessionACL::Owner && self.request.uid() != se.session_owner)
        {
            {
                match op {
                    // Only allow operations that the kernel may issue without a uid set
                    ll::Operation::Init(_)
                    | ll::Operation::Destroy(_)
                    | ll::Operation::Read(_)
                    | ll::Operation::ReadDir(_)
                    | ll::Operation::BatchForget(_)
                    | ll::Operation::Forget(_)
                    | ll::Operation::Write(_)
                    | ll::Operation::FSync(_)
                    | ll::Operation::FSyncDir(_)
                    | ll::Operation::Release(_)
                    | ll::Operation::ReleaseDir(_)
                    | ll::Operation::SyncFs(_) => {}
                    ll::Operation::ReadDirPlus(_) => {}
                    _ => {
                        return Err(Errno::EACCES);
                    }
                }
            }
        }

        let filesystem = se.filesystem;
        let request = Request::from_header(self.request.header(), self.mapping);

        let client = self.request.nodeid();
        let inode = |ino| self.session.as_ref().map_or(ino, |s| s.inode(ino));
        let node = inode(client);
        let release = matches!(op, ll::Operation::Release(_) | ll::Operation::ReleaseDir(_));
        let resolve = |ino, fh| {
            self.session
                .as_ref()
                .map_or(Ok(fh), |s| s.handle(ino, fh, release))
        };
        let handle = |fh| resolve(client, fh);
        match op {
            // Filesystem initialization - should not happen after handshake completed
            ll::Operation::Init(_) => {
                error!("Unexpected FUSE_INIT after handshake completed");
                return Err(Errno::EIO);
            }
            ll::Operation::Destroy(_x) => {
                // DESTROY requests are handled by dispatch().
                return Err(Errno::EIO);
            }

            ll::Operation::Interrupt(_) => {
                // TODO: handle FUSE_INTERRUPT
                return Err(Errno::ENOSYS);
            }

            ll::Operation::Lookup(x) => {
                filesystem.lookup(
                    &request,
                    node,
                    x.name().as_ref(),
                    self.tracked(Some(x.name().as_ref()), OpenFlags(0), false),
                );
            }
            ll::Operation::Forget(x) => {
                if let Some(session) = &self.session {
                    session.forget(client, x.nlookup());
                }
                filesystem.forget(&request, node, x.nlookup()); // no reply
            }
            ll::Operation::GetAttr(_attr) => {
                filesystem.getattr(
                    &request,
                    node,
                    _attr.file_handle().map(handle).transpose()?,
                    self.reply(),
                );
            }
            ll::Operation::SetAttr(x) => {
                filesystem.setattr(
                    &request,
                    node,
                    x.mode(),
                    x.uid().map(|id| self.mapping.uid.to_filesystem(id)),
                    x.gid().map(|id| self.mapping.gid.to_filesystem(id)),
                    x.size(),
                    x.atime(),
                    x.mtime(),
                    x.ctime(),
                    x.file_handle().map(handle).transpose()?,
                    x.crtime(),
                    x.chgtime(),
                    x.bkuptime(),
                    x.flags(),
                    self.reply(),
                );
            }
            ll::Operation::ReadLink(_) => {
                filesystem.readlink(&request, node, self.reply());
            }
            ll::Operation::MkNod(x) => {
                filesystem.mknod(
                    &request,
                    node,
                    x.name().as_ref(),
                    x.mode(),
                    x.umask(),
                    x.rdev(),
                    self.tracked(Some(x.name().as_ref()), OpenFlags(0), false),
                );
            }
            ll::Operation::MkDir(x) => {
                filesystem.mkdir(
                    &request,
                    node,
                    x.name().as_ref(),
                    x.mode(),
                    x.umask(),
                    self.tracked(Some(x.name().as_ref()), OpenFlags(0), false),
                );
            }
            ll::Operation::Unlink(x) => {
                filesystem.unlink(&request, node, x.name().as_ref(), self.reply());
            }
            ll::Operation::RmDir(x) => {
                filesystem.rmdir(&request, node, x.name().as_ref(), self.reply());
            }
            ll::Operation::SymLink(x) => {
                filesystem.symlink(
                    &request,
                    node,
                    x.link_name().as_ref(),
                    Path::new(x.target()),
                    self.tracked(Some(x.link_name().as_ref()), OpenFlags(0), false),
                );
            }
            ll::Operation::Rename(x) => {
                filesystem.rename(
                    &request,
                    node,
                    x.src().name.as_ref(),
                    inode(x.dest().dir),
                    x.dest().name.as_ref(),
                    RenameFlags::empty(),
                    self.reply(),
                );
            }
            ll::Operation::Link(x) => {
                filesystem.link(
                    &request,
                    inode(x.inode_no()),
                    node,
                    x.dest().name.as_ref(),
                    self.tracked(Some(x.dest().name.as_ref()), OpenFlags(0), false),
                );
            }
            ll::Operation::Open(x) => {
                filesystem.open(
                    &request,
                    node,
                    x.flags(),
                    self.tracked(None, x.flags(), false),
                );
            }
            ll::Operation::Read(x) => {
                filesystem.read(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.offset()?,
                    x.size(),
                    x.flags(),
                    x.lock_owner(),
                    self.reply(),
                );
            }
            ll::Operation::Write(x) => {
                filesystem.write(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.offset()?,
                    x.data(),
                    x.write_flags(),
                    x.flags(),
                    x.lock_owner(),
                    self.reply(),
                );
            }
            ll::Operation::Flush(x) => {
                filesystem.flush(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.lock_owner(),
                    self.reply(),
                );
            }
            ll::Operation::Release(x) => {
                filesystem.release(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.flags(),
                    x.lock_owner(),
                    x.flush(),
                    self.reply(),
                );
            }
            ll::Operation::FSync(x) => {
                filesystem.fsync(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.fdatasync(),
                    self.reply(),
                );
            }
            ll::Operation::OpenDir(x) => {
                filesystem.opendir(
                    &request,
                    node,
                    x.flags(),
                    self.tracked(None, x.flags(), true),
                );
            }
            ll::Operation::ReadDir(x) => {
                filesystem.readdir(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.offset(),
                    ReplyDirectory::new(
                        self.request.unique(),
                        self.sender.clone(),
                        x.size() as usize,
                    ),
                );
            }
            ll::Operation::ReleaseDir(x) => {
                filesystem.releasedir(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.flags(),
                    self.reply(),
                );
            }
            ll::Operation::FSyncDir(x) => {
                filesystem.fsyncdir(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.fdatasync(),
                    self.reply(),
                );
            }
            ll::Operation::StatFs(_) => {
                filesystem.statfs(&request, node, self.reply());
            }
            ll::Operation::SyncFs(_) => {
                filesystem.syncfs(&request, node, self.reply());
            }
            ll::Operation::SetXAttr(x) => {
                filesystem.setxattr(
                    &request,
                    node,
                    x.name(),
                    x.value(),
                    x.flags(),
                    x.position(),
                    self.reply(),
                );
            }
            ll::Operation::GetXAttr(x) => {
                filesystem.getxattr(&request, node, x.name(), x.size_u32(), self.reply());
            }
            ll::Operation::ListXAttr(x) => {
                filesystem.listxattr(&request, node, x.size(), self.reply());
            }
            ll::Operation::RemoveXAttr(x) => {
                filesystem.removexattr(&request, node, x.name(), self.reply());
            }
            ll::Operation::Access(x) => {
                filesystem.access(&request, node, x.mask(), self.reply());
            }
            ll::Operation::Create(x) => {
                filesystem.create(
                    &request,
                    node,
                    x.name().as_ref(),
                    x.mode(),
                    x.umask(),
                    x.flags(),
                    self.tracked(Some(x.name().as_ref()), OpenFlags(x.flags()), false),
                );
            }
            ll::Operation::GetLk(x) => {
                filesystem.getlk(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.lock_owner(),
                    x.lock().range.0,
                    x.lock().range.1,
                    x.lock().typ,
                    x.lock().pid,
                    self.reply(),
                );
            }
            ll::Operation::SetLk(x) => {
                filesystem.setlk(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.lock_owner(),
                    x.lock().range.0,
                    x.lock().range.1,
                    x.lock().typ,
                    x.lock().pid,
                    x.sleep(),
                    self.reply(),
                );
            }
            ll::Operation::BMap(x) => {
                filesystem.bmap(&request, node, x.block_size(), x.block(), self.reply());
            }

            ll::Operation::IoCtl(x) => {
                if x.unrestricted() {
                    return Err(Errno::ENOSYS);
                }
                filesystem.ioctl(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.flags(),
                    x.command(),
                    x.in_data(),
                    x.out_size(),
                    self.reply(),
                );
            }
            ll::Operation::Poll(x) => {
                let ph = PollNotifier::new(self.sender.clone(), x.kernel_handle());

                filesystem.poll(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    ph,
                    x.events(),
                    x.flags(),
                    self.reply(),
                );
            }
            ll::Operation::NotifyReply(_) => {
                // TODO: handle FUSE_NOTIFY_REPLY
                return Err(Errno::ENOSYS);
            }
            ll::Operation::BatchForget(x) => {
                let nodes = ForgetOne::slice_from_inner(x.nodes());
                if let Some(session) = &self.session {
                    let mapped: Vec<_> = nodes
                        .iter()
                        .map(|n| {
                            let local = session.inode(n.nodeid());
                            session.forget(n.nodeid(), n.nlookup());
                            ForgetOne::new(local, n.nlookup())
                        })
                        .collect();
                    filesystem.batch_forget(&request, &mapped);
                } else {
                    filesystem.batch_forget(&request, nodes);
                }
            }
            ll::Operation::FAllocate(x) => {
                filesystem.fallocate(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.offset()?,
                    x.len()?,
                    x.mode(),
                    self.reply(),
                );
            }
            ll::Operation::ReadDirPlus(x) => {
                filesystem.readdirplus(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.offset(),
                    ReplyDirectoryPlus::new(
                        self.request.unique(),
                        self.tracked_sender(None, OpenFlags(0), true),
                        x.size() as usize,
                    )
                    .with_mapping(self.mapping),
                );
            }
            ll::Operation::Rename2(x) => {
                filesystem.rename(
                    &request,
                    inode(x.from().dir),
                    x.from().name.as_ref(),
                    inode(x.to().dir),
                    x.to().name.as_ref(),
                    x.flags(),
                    self.reply(),
                );
            }
            ll::Operation::Lseek(x) => {
                filesystem.lseek(
                    &request,
                    node,
                    handle(x.file_handle())?,
                    x.offset(),
                    x.whence(),
                    self.reply(),
                );
            }
            ll::Operation::CopyFileRange(x) => {
                let (i, o) = (x.src()?, x.dest()?);
                filesystem.copy_file_range(
                    &request,
                    inode(i.inode),
                    resolve(i.inode, i.file_handle)?,
                    i.offset,
                    inode(o.inode),
                    resolve(o.inode, o.file_handle)?,
                    o.offset,
                    x.len(),
                    x.flags(),
                    self.reply(),
                );
            }
            #[cfg(target_os = "macos")]
            ll::Operation::SetVolName(x) => {
                filesystem.setvolname(&request, x.name(), self.reply());
            }
            #[cfg(target_os = "macos")]
            ll::Operation::GetXTimes(x) => {
                filesystem.getxtimes(&request, inode(x.nodeid()), self.reply());
            }
            #[cfg(target_os = "macos")]
            ll::Operation::Exchange(x) => {
                filesystem.exchange(
                    &request,
                    inode(x.from().dir),
                    x.from().name.as_ref(),
                    inode(x.to().dir),
                    x.to().name.as_ref(),
                    x.options(),
                    self.reply(),
                );
            }

            ll::Operation::CuseInit(_) => {
                // TODO: handle CUSE_INIT
                return Err(Errno::ENOSYS);
            }
        }
        Ok(None)
    }

    /// Create a reply object for this request that can be passed to the filesystem
    /// implementation and makes sure that a request is replied exactly once
    pub(crate) fn reply<T: Reply>(&self) -> T {
        T::new(self.request.unique(), self.sender.clone()).with_mapping(self.mapping)
    }
}
