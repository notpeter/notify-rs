//! Watcher implementation for illumos and Solaris file event notification (FEN).

use crate::{
    Config, Error, ErrorKind, Event, EventHandler, EventKind, EventKindMask, RecursiveMode, Result,
    Watcher,
    event::{AccessKind, CreateKind, DataChange, MetadataKind, ModifyKind, RemoveKind, RenameMode},
    paths::{
        WatchMetadata, WatchPath, absolute_path, is_preserved_watch_root, preserved_watch_mode,
        preserved_watch_roots, recursive_user_watch_ancestor, reported_path,
    },
    unbounded,
};
use std::{
    collections::{HashMap, HashSet},
    ffi::CString,
    fs::{self, Metadata},
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    ptr,
    sync::{
        Arc,
        mpsc::{Receiver, Sender},
    },
    thread,
};
use walkdir::WalkDir;

// libc exposes the event-port functions and port_event, but not the FEN-specific
// file_obj_t type or event constants from <sys/port.h>.
const FILE_ACCESS: libc::c_int = 0x0000_0001;
const FILE_MODIFIED: libc::c_int = 0x0000_0002;
const FILE_ATTRIB: libc::c_int = 0x0000_0004;
const FILE_DELETE: libc::c_int = 0x0000_0010;
const FILE_RENAME_TO: libc::c_int = 0x0000_0020;
const FILE_RENAME_FROM: libc::c_int = 0x0000_0040;
const FILE_TRUNC: libc::c_int = 0x0010_0000;
const FILE_NOFOLLOW: libc::c_int = 0x1000_0000;
const UNMOUNTED: libc::c_int = 0x2000_0000;
const MOUNTEDOVER: libc::c_int = 0x4000_0000;

const TERMINAL_EVENTS: libc::c_int =
    FILE_DELETE | FILE_RENAME_TO | FILE_RENAME_FROM | UNMOUNTED | MOUNTEDOVER;

#[repr(C)]
struct FileObject {
    access_time: libc::timespec,
    modification_time: libc::timespec,
    change_time: libc::timespec,
    padding: [libc::uintptr_t; 3],
    name: libc::uintptr_t,
}

impl FileObject {
    fn new(name: &CString) -> Self {
        Self {
            access_time: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            modification_time: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            change_time: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            padding: [0; 3],
            name: name.as_ptr() as libc::uintptr_t,
        }
    }
}

struct Watch {
    object: Box<FileObject>,
    _name: CString,
    token: usize,
    metadata: WatchMetadata,
    is_dir: bool,
    dereference: bool,
    children: HashSet<PathBuf>,
}

impl Watch {
    fn tracks_children(&self) -> bool {
        self.is_dir && (self.metadata.is_recursive || self.metadata.is_user_watch)
    }
}

struct EventLoop {
    running: bool,
    port: Arc<OwnedFd>,
    event_loop_rx: Receiver<EventLoopMessage>,
    event_handler: Box<dyn EventHandler>,
    watches: HashMap<PathBuf, Watch>,
    paths_by_token: HashMap<usize, PathBuf>,
    next_token: usize,
    follow_symlinks: bool,
    event_kinds: EventKindMask,
}

enum EventLoopMessage {
    AddWatch(WatchPath, RecursiveMode, Sender<Result<()>>),
    RemoveWatch(PathBuf, Sender<Result<()>>),
    GetWatchedPaths(Sender<Vec<(PathBuf, RecursiveMode)>>),
    Shutdown,
}

/// Watcher implementation based on illumos and Solaris event ports.
///
/// Directory access events are not reported. Maintaining recursive watches requires reading
/// directories, and reporting those reads would consume FEN's one-shot association before later
/// child mutations can be observed.
#[derive(Debug)]
pub struct EventPortWatcher {
    channel: Sender<EventLoopMessage>,
    port: Arc<OwnedFd>,
}

impl EventLoop {
    fn new(
        event_loop_rx: Receiver<EventLoopMessage>,
        event_handler: Box<dyn EventHandler>,
        config: Config,
    ) -> Result<Self> {
        let port = unsafe { libc::port_create() };
        if port == -1 {
            return Err(Error::io(io::Error::last_os_error()));
        }

        let port = Arc::new(unsafe { OwnedFd::from_raw_fd(port) });
        Ok(Self {
            running: true,
            port,
            event_loop_rx,
            event_handler,
            watches: HashMap::new(),
            paths_by_token: HashMap::new(),
            next_token: 1,
            follow_symlinks: config.follow_symlinks(),
            event_kinds: config.event_kinds(),
        })
    }

    fn run(mut self) -> Result<()> {
        thread::Builder::new()
            .name("notify-rs event port loop".to_string())
            .spawn(move || self.event_loop_thread())
            .map(|_| ())
            .map_err(Error::io)
    }

    fn event_loop_thread(&mut self) {
        while self.running {
            let mut event = MaybeUninit::<libc::port_event>::uninit();
            let result = unsafe {
                libc::port_get(self.port.as_raw_fd(), event.as_mut_ptr(), ptr::null_mut())
            };
            if result == -1 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                self.event_handler.handle_event(Err(Error::io(error)));
                break;
            }

            let event = unsafe { event.assume_init() };
            match libc::c_int::from(event.portev_source) {
                libc::PORT_SOURCE_FILE => self.handle_file_event(event),
                libc::PORT_SOURCE_USER => self.handle_messages(),
                source => self.event_handler.handle_event(Err(Error::generic(&format!(
                    "event port returned unexpected source {source}"
                )))),
            }
        }
    }

    fn handle_messages(&mut self) {
        while let Ok(message) = self.event_loop_rx.try_recv() {
            match message {
                EventLoopMessage::AddWatch(path, recursive_mode, sender) => {
                    if sender
                        .send(self.add_watch(path, recursive_mode.is_recursive(), true))
                        .is_err()
                    {
                        log::debug!("event port watch caller disconnected");
                    }
                }
                EventLoopMessage::RemoveWatch(path, sender) => {
                    if sender.send(self.remove_watch(path, false)).is_err() {
                        log::debug!("event port unwatch caller disconnected");
                    }
                }
                EventLoopMessage::GetWatchedPaths(sender) => {
                    let watched_paths = self
                        .watches
                        .values()
                        .filter(|watch| watch.metadata.is_user_watch)
                        .map(|watch| {
                            (
                                watch.metadata.reported_path.clone(),
                                if watch.metadata.user_is_recursive {
                                    RecursiveMode::Recursive
                                } else {
                                    RecursiveMode::NonRecursive
                                },
                            )
                        })
                        .collect();
                    if sender.send(watched_paths).is_err() {
                        log::debug!("event port watched-paths caller disconnected");
                    }
                }
                EventLoopMessage::Shutdown => {
                    self.running = false;
                    break;
                }
            }
        }
    }

    fn handle_file_event(&mut self, event: libc::port_event) {
        let token = event.portev_user as usize;
        let Some(path) = self.paths_by_token.get(&token).cloned() else {
            return;
        };
        let events = event.portev_events;
        log::trace!("event port event for {}: {events:#x}", path.display());

        let Some((reported, is_dir)) = self
            .watches
            .get(&path)
            .map(|watch| (watch.metadata.reported_path.clone(), watch.is_dir))
        else {
            return;
        };

        if events & TERMINAL_EVENTS != 0 {
            if let Some(parent) = path.parent()
                && let Some(parent_watch) = self.watches.get_mut(parent)
            {
                parent_watch.children.remove(&path);
            }

            let event = if events & FILE_DELETE != 0 {
                Event::new(EventKind::Remove(if is_dir {
                    RemoveKind::Folder
                } else {
                    RemoveKind::File
                }))
                .add_path(reported)
            } else if events & FILE_RENAME_FROM != 0 {
                Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::From))).add_path(reported)
            } else if events & FILE_RENAME_TO != 0 {
                Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::To))).add_path(reported)
            } else if events & UNMOUNTED != 0 {
                Event::new(EventKind::Remove(RemoveKind::Other))
                    .add_path(reported)
                    .set_info("unmount")
            } else {
                Event::new(EventKind::Remove(RemoveKind::Other))
                    .add_path(reported)
                    .set_info("mounted over")
            };

            if let Err(error) = self.remove_watch(path, true)
                && !matches!(error.kind, ErrorKind::WatchNotFound)
            {
                self.event_handler.handle_event(Err(error));
            }
            self.emit(event);
            return;
        }

        if let Err(error) = self.associate_path(&path) {
            self.event_handler.handle_event(Err(error));
            return;
        }

        if events & FILE_MODIFIED != 0 {
            let tracks_children = self.watches.get(&path).is_some_and(Watch::tracks_children);
            if tracks_children {
                self.rescan_directory(&path);
            } else {
                self.emit(
                    Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Any)))
                        .add_path(reported.clone()),
                );
            }
        }
        if events & FILE_TRUNC != 0 {
            self.emit(
                Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Size)))
                    .add_path(reported.clone()),
            );
        }
        if events & FILE_ATTRIB != 0 {
            self.emit(
                Event::new(EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any)))
                    .add_path(reported.clone()),
            );
        }
        if events & FILE_ACCESS != 0 {
            self.emit(Event::new(EventKind::Access(AccessKind::Any)).add_path(reported));
        }
    }

    fn rescan_directory(&mut self, path: &Path) {
        let current_children = match read_children(path) {
            Ok(children) => children,
            Err(error) => {
                self.event_handler
                    .handle_event(Err(Error::io(error).add_path(path.to_path_buf())));
                return;
            }
        };

        let Some((previous_children, is_recursive, reported_root)) =
            self.watches.get_mut(path).map(|watch| {
                let previous = std::mem::replace(&mut watch.children, current_children.clone());
                (
                    previous,
                    watch.metadata.is_recursive,
                    watch.metadata.reported_path.clone(),
                )
            })
        else {
            return;
        };

        let mut removed = previous_children
            .difference(&current_children)
            .cloned()
            .collect::<Vec<_>>();
        let mut added = current_children
            .difference(&previous_children)
            .cloned()
            .collect::<Vec<_>>();
        removed.sort();
        added.sort();

        for child in &removed {
            let (reported, kind) = self.watches.get(child).map_or_else(
                || (reported_path(path, &reported_root, child), RemoveKind::Any),
                |watch| {
                    (
                        watch.metadata.reported_path.clone(),
                        if watch.is_dir {
                            RemoveKind::Folder
                        } else {
                            RemoveKind::File
                        },
                    )
                },
            );
            if self.watches.contains_key(child)
                && let Err(error) = self.remove_watch(child.clone(), true)
            {
                self.event_handler.handle_event(Err(error));
            }
            self.emit(Event::new(EventKind::Remove(kind)).add_path(reported));
        }

        for child in &added {
            let requested = reported_path(path, &reported_root, child);
            let kind = match self.path_metadata(child) {
                Ok(metadata) if metadata.is_dir() => CreateKind::Folder,
                Ok(metadata) if metadata.is_file() => CreateKind::File,
                Ok(_) => CreateKind::Other,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    self.event_handler
                        .handle_event(Err(Error::io(error).add_path(requested)));
                    continue;
                }
            };
            if let Err(error) = self.add_watch(
                WatchPath::from_parts(child.clone(), requested.clone()),
                is_recursive,
                false,
            ) {
                if !is_not_found(&error) {
                    self.event_handler.handle_event(Err(error));
                }
                continue;
            }
            self.emit(Event::new(EventKind::Create(kind)).add_path(requested));
        }

        if removed.is_empty() && added.is_empty() {
            self.emit(
                Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Any)))
                    .add_path(reported_root),
            );
        }
    }

    fn emit(&mut self, event: Event) {
        if self.event_kinds.matches(&event.kind) {
            self.event_handler.handle_event(Ok(event));
        }
    }

    fn add_watch(
        &mut self,
        path: WatchPath,
        is_recursive: bool,
        is_user_watch: bool,
    ) -> Result<()> {
        let path_is_dir = self
            .path_metadata(&path.absolute)
            .map_err(Error::io_watch)?
            .is_dir();
        let requested_is_recursive = is_recursive && path_is_dir;

        if is_user_watch {
            if let Some(watch) = self
                .watches
                .get(&path.absolute)
                .filter(|watch| watch.metadata.is_user_watch)
            {
                if watch.metadata.user_is_recursive == requested_is_recursive
                    && watch.metadata.reported_path == path.requested
                {
                    return Ok(());
                }

                let inherited_recursive_root =
                    if !requested_is_recursive && path_is_dir && watch.metadata.is_recursive {
                        recursive_user_watch_ancestor(
                            &path.absolute,
                            self.watches
                                .iter()
                                .map(|(path, watch)| (path, &watch.metadata)),
                        )
                    } else {
                        None
                    };
                let replaced_path = path.absolute.clone();
                self.remove_watch(replaced_path.clone(), false)?;

                if let Some((ancestor_path, ancestor_reported_path)) = inherited_recursive_root {
                    for entry in WalkDir::new(&replaced_path)
                        .follow_links(self.follow_symlinks)
                        .into_iter()
                    {
                        let absolute = match entry {
                            Ok(entry) => entry.into_path(),
                            Err(error) if walkdir_error_is_not_found(&error) => continue,
                            Err(error) => return Err(map_walkdir_error(error)),
                        };
                        let requested =
                            reported_path(&ancestor_path, &ancestor_reported_path, &absolute);
                        if let Err(error) = self.add_single_watch(
                            WatchPath::from_parts(absolute, requested),
                            true,
                            false,
                        ) && !is_not_found(&error)
                        {
                            return Err(error);
                        }
                    }
                }
            }
        }

        if requested_is_recursive {
            let root = path;
            let mut first = true;
            for entry in WalkDir::new(&root.absolute)
                .follow_links(self.follow_symlinks)
                .into_iter()
            {
                let entry = entry.map_err(map_walkdir_error)?;
                self.add_single_watch(root.child(entry.into_path()), true, is_user_watch && first)?;
                first = false;
            }
        } else {
            let root = path.absolute.clone();
            self.add_single_watch(path, false, is_user_watch)?;
            if path_is_dir && is_user_watch {
                let children = self
                    .watches
                    .get(&root)
                    .map(|watch| watch.children.iter().cloned().collect::<Vec<_>>())
                    .unwrap_or_default();
                let reported_root = self
                    .watches
                    .get(&root)
                    .map(|watch| watch.metadata.reported_path.clone())
                    .unwrap_or_else(|| root.clone());
                for child in children {
                    let requested = reported_path(&root, &reported_root, &child);
                    if let Err(error) =
                        self.add_single_watch(WatchPath::from_parts(child, requested), false, false)
                        && !is_not_found(&error)
                    {
                        return Err(error);
                    }
                }
            }
        }

        Ok(())
    }

    fn add_single_watch(
        &mut self,
        path: WatchPath,
        is_recursive: bool,
        is_user_watch: bool,
    ) -> Result<()> {
        let metadata = self
            .path_metadata(&path.absolute)
            .map_err(|error| Error::io_watch(error).add_path(path.requested.clone()))?;
        let is_dir = metadata.is_dir();
        let existing_watch = self.watches.get(&path.absolute);
        let watch_metadata = WatchMetadata::new(
            &path,
            is_recursive,
            is_user_watch,
            existing_watch.map(|watch| &watch.metadata),
            self.watches
                .iter()
                .map(|(path, watch)| (path, &watch.metadata)),
        );
        let children = if is_dir && (watch_metadata.is_recursive || watch_metadata.is_user_watch) {
            read_children(&path.absolute)
                .map_err(|error| Error::io(error).add_path(path.requested.clone()))?
        } else {
            HashSet::new()
        };
        let name = CString::new(path.absolute.as_os_str().as_bytes()).map_err(|_| {
            Error::io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "event port paths cannot contain NUL bytes",
            ))
            .add_path(path.requested.clone())
        })?;
        let token = self.next_token;
        self.next_token = self
            .next_token
            .checked_add(1)
            .ok_or_else(|| Error::generic("event port watch token overflow"))?;
        let object = Box::new(FileObject::new(&name));
        let watch = Watch {
            object,
            _name: name,
            token,
            metadata: watch_metadata,
            is_dir,
            dereference: self.follow_symlinks,
            children,
        };

        if let Some(previous) = self.watches.remove(&path.absolute) {
            self.paths_by_token.remove(&previous.token);
            self.dissociate_watch(&previous)?;
        }
        self.associate_watch(&watch, &path.requested)?;
        self.paths_by_token.insert(token, path.absolute.clone());
        self.watches.insert(path.absolute, watch);
        Ok(())
    }

    fn remove_watch(&mut self, path: PathBuf, remove_recursive: bool) -> Result<()> {
        let preserved_roots = preserved_watch_roots(
            &path,
            remove_recursive,
            self.watches
                .iter()
                .map(|(path, watch)| (path, &watch.metadata)),
        );
        let watch = self
            .watches
            .remove(&path)
            .ok_or_else(|| Error::watch_not_found().add_path(path.clone()))?;
        let removes_descendants = watch.metadata.is_recursive || remove_recursive;
        self.paths_by_token.remove(&watch.token);
        self.dissociate_watch(&watch)?;

        if removes_descendants {
            let mut remove_list = Vec::new();
            let mut reset_list = Vec::new();
            for candidate in self
                .watches
                .keys()
                .filter(|candidate| candidate.starts_with(&path))
            {
                if let Some(user_is_recursive) = preserved_watch_mode(candidate, &preserved_roots) {
                    if !user_is_recursive || is_preserved_watch_root(candidate, &preserved_roots) {
                        reset_list.push(candidate.clone());
                    }
                    continue;
                }
                remove_list.push(candidate.clone());
            }

            for candidate in remove_list {
                if let Some(watch) = self.watches.remove(&candidate) {
                    self.paths_by_token.remove(&watch.token);
                    self.dissociate_watch(&watch)?;
                }
            }
            for candidate in reset_list {
                if let Some(watch) = self.watches.get_mut(&candidate) {
                    watch.metadata.is_recursive = watch.metadata.user_is_recursive;
                }
            }
        }

        Ok(())
    }

    fn associate_path(&self, path: &Path) -> Result<()> {
        let watch = self
            .watches
            .get(path)
            .ok_or_else(|| Error::watch_not_found().add_path(path.to_path_buf()))?;
        self.associate_watch(watch, &watch.metadata.reported_path)
    }

    fn associate_watch(&self, watch: &Watch, reported_path: &Path) -> Result<()> {
        let mut events = 0;
        if watch.tracks_children() || self.event_kinds.intersects(EventKindMask::MODIFY_DATA) {
            events |= FILE_MODIFIED | FILE_TRUNC;
        }
        if self.event_kinds.intersects(EventKindMask::MODIFY_META) {
            events |= FILE_ATTRIB;
        }
        // Walking a directory accesses it. Subscribing recursive directory watches to
        // FILE_ACCESS would therefore consume their one-shot association during setup and
        // leave a window in which child mutations are lost before the event loop can rearm it.
        if !watch.is_dir
            && self.event_kinds.intersects(
                EventKindMask::ACCESS_OPEN
                    | EventKindMask::ACCESS_CLOSE
                    | EventKindMask::ACCESS_CLOSE_NOWRITE,
            )
        {
            events |= FILE_ACCESS;
        }
        if events == 0 {
            // FEN exception events are delivered implicitly, but port_associate still requires a
            // watchable event bit when the caller only requested create, remove, or rename events.
            events = FILE_ATTRIB;
        }
        if !watch.dereference {
            events |= FILE_NOFOLLOW;
        }

        let result = unsafe {
            libc::port_associate(
                self.port.as_raw_fd(),
                libc::PORT_SOURCE_FILE,
                (&*watch.object as *const FileObject) as libc::uintptr_t,
                events,
                watch.token as *mut libc::c_void,
            )
        };
        if result == -1 {
            Err(Error::io_watch(io::Error::last_os_error()).add_path(reported_path.to_path_buf()))
        } else {
            Ok(())
        }
    }

    fn dissociate_watch(&self, watch: &Watch) -> Result<()> {
        let result = unsafe {
            libc::port_dissociate(
                self.port.as_raw_fd(),
                libc::PORT_SOURCE_FILE,
                (&*watch.object as *const FileObject) as libc::uintptr_t,
            )
        };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                return Err(Error::io(error).add_path(watch.metadata.reported_path.clone()));
            }
        }
        Ok(())
    }

    fn path_metadata(&self, path: &Path) -> io::Result<Metadata> {
        if self.follow_symlinks {
            fs::metadata(path)
        } else {
            fs::symlink_metadata(path)
        }
    }
}

impl EventPortWatcher {
    fn from_event_handler(event_handler: Box<dyn EventHandler>, config: Config) -> Result<Self> {
        let (channel, event_loop_rx) = unbounded();
        let event_loop = EventLoop::new(event_loop_rx, event_handler, config)?;
        let port = Arc::clone(&event_loop.port);
        event_loop.run()?;
        Ok(Self { channel, port })
    }

    fn request<T>(&self, make_message: impl FnOnce(Sender<T>) -> EventLoopMessage) -> Result<T> {
        let (sender, receiver) = unbounded();
        self.channel.send(make_message(sender))?;
        wake_port(self.port.as_raw_fd())?;
        receiver.recv().map_err(Error::from)
    }
}

impl Watcher for EventPortWatcher {
    fn new<F: EventHandler>(event_handler: F, config: Config) -> Result<Self> {
        Self::from_event_handler(Box::new(event_handler), config)
    }

    fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> Result<()> {
        let path = WatchPath::new(path)?;
        self.request(|sender| EventLoopMessage::AddWatch(path, recursive_mode, sender))?
    }

    fn unwatch(&mut self, path: &Path) -> Result<()> {
        let path = absolute_path(path)?;
        self.request(|sender| EventLoopMessage::RemoveWatch(path, sender))?
    }

    fn watched_paths(&self) -> Result<Vec<(PathBuf, RecursiveMode)>> {
        self.request(EventLoopMessage::GetWatchedPaths)
    }

    fn kind() -> crate::WatcherKind {
        crate::WatcherKind::EventPort
    }
}

impl Drop for EventPortWatcher {
    fn drop(&mut self) {
        if self.channel.send(EventLoopMessage::Shutdown).is_ok()
            && let Err(error) = wake_port(self.port.as_raw_fd())
        {
            log::debug!("failed to wake event port during shutdown: {error}");
        }
    }
}

fn wake_port(port: RawFd) -> Result<()> {
    let result = unsafe { libc::port_send(port, 0, ptr::null_mut()) };
    if result == -1 {
        Err(Error::io(io::Error::last_os_error()))
    } else {
        Ok(())
    }
}

fn read_children(path: &Path) -> io::Result<HashSet<PathBuf>> {
    fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect()
}

fn map_walkdir_error(error: walkdir::Error) -> Error {
    let message = error.to_string();
    match error.into_io_error() {
        Some(error) => Error::io(error),
        None => Error::generic(&message),
    }
}

fn walkdir_error_is_not_found(error: &walkdir::Error) -> bool {
    error
        .io_error()
        .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn is_not_found(error: &Error) -> bool {
    matches!(error.kind, ErrorKind::PathNotFound)
        || matches!(&error.kind, ErrorKind::Io(error) if error.kind() == io::ErrorKind::NotFound)
}

#[cfg(test)]
mod tests {
    use std::{
        fs::OpenOptions,
        io::{Seek, SeekFrom, Write},
        time::Duration,
    };

    use super::*;
    use crate::test::{self, expected, testdir};

    #[test]
    fn watch_is_rearmed_after_each_event() {
        let directory = testdir();
        let file_path = directory.path().join("file");
        fs::write(&file_path, "zero").expect("create watched file");

        let (sender, receiver) = std::sync::mpsc::channel();
        let mut watcher = EventPortWatcher::new(
            sender,
            Config::default().with_event_kinds(EventKindMask::MODIFY_DATA),
        )
        .expect("create watcher");
        watcher
            .watch(&file_path, RecursiveMode::NonRecursive)
            .expect("watch file");

        let mut file = OpenOptions::new()
            .write(true)
            .open(&file_path)
            .expect("open watched file");
        for contents in [b"one!", b"two!"] {
            file.seek(SeekFrom::Start(0)).expect("seek watched file");
            file.write_all(contents).expect("modify watched file");
            file.sync_all().expect("sync watched file");

            let event = receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("receive modification event")
                .expect("successful modification event");
            assert!(
                matches!(
                    event.kind,
                    EventKind::Modify(ModifyKind::Data(DataChange::Any))
                ),
                "unexpected event: {event:?}"
            );
            assert_eq!(event.paths, [file_path.clone()]);
        }
    }

    #[test]
    fn nofollow_watch_with_only_terminal_events_is_valid() {
        let directory = testdir();
        let file_path = directory.path().join("file");
        fs::write(&file_path, "contents").expect("create watched file");

        let (sender, receiver) = std::sync::mpsc::channel();
        let mut watcher = EventPortWatcher::new(
            sender,
            Config::default()
                .with_follow_symlinks(false)
                .with_event_kinds(EventKindMask::REMOVE),
        )
        .expect("create watcher");
        watcher
            .watch(&file_path, RecursiveMode::NonRecursive)
            .expect("watch file without following links");

        fs::remove_file(&file_path).expect("remove watched file");
        let event = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("receive removal event")
            .expect("successful removal event");
        assert_eq!(event.kind, EventKind::Remove(RemoveKind::File));
        assert_eq!(event.paths, [file_path]);
    }

    #[test]
    fn recursive_watch_is_installed_before_directory_create_event_is_delivered() {
        let directory = testdir();
        let root = directory.path();
        let child = root.join("child");
        let file = child.join("created-from-handler.txt");

        let callback_child = child.clone();
        let callback_file = file.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut watcher = EventPortWatcher::new(
            move |event: Result<Event>| {
                if event.as_ref().is_ok_and(|event| {
                    matches!(event.kind, EventKind::Create(CreateKind::Folder))
                        && event.paths.contains(&callback_child)
                }) {
                    fs::write(&callback_file, "created by event handler")
                        .expect("create file from directory-create event handler");
                }
                if sender.send(event).is_err() {
                    log::debug!("event port test receiver disconnected");
                }
            },
            Config::default(),
        )
        .expect("create watcher");
        watcher
            .watch(root, RecursiveMode::Recursive)
            .expect("watch recursively");

        fs::create_dir(&child).expect("create child directory");

        let mut receiver = test::Receiver {
            rx: receiver,
            timeout: Duration::from_secs(5),
            detect_changes: None,
            kind: crate::WatcherKind::EventPort,
        };
        receiver.wait_unordered([
            expected(&child).create_folder(),
            expected(&file).create_file(),
        ]);
    }
}
