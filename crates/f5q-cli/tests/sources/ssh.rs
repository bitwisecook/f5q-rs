// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! A loopback SSH server with the `tmsh` commands and the SFTP reads that
//! `fetch` and `tmsh-read` use.

#![allow(
    clippy::unused_async_trait_impl,
    reason = "the handler traits are asynchronous"
)]

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Error, Preferred, kex};
use russh_sftp::protocol::{
    Attrs, Data, FileAttributes, Handle, OpenFlags, SftpHandle, SftpString, Status, StatusCode,
    Version,
};
use tokio::net::TcpListener;

use super::{PASSWORD, USER, checkout_ucs, shell};

type Log = Arc<Mutex<Vec<String>>>;

/// The files that `tmsh save` left on the device.
type Saved = Arc<Mutex<BTreeSet<String>>>;

pub struct Endpoint {
    pub port: u16,
    commands: Log,
    saved: Saved,
}

impl Endpoint {
    /// Serve until the test process ends.
    pub fn start() -> Self {
        Self::start_with(Preferred::DEFAULT)
    }

    /// Offers the key exchanges of a BIG-IP in FIPS mode, and no other.
    pub fn start_fips() -> Self {
        Self::start_with(Preferred {
            kex: vec![kex::ECDH_SHA2_NISTP256, kex::ECDH_SHA2_NISTP384].into(),
            ..Preferred::DEFAULT
        })
    }

    fn start_with(preferred: Preferred) -> Self {
        let commands = Log::default();
        let saved = Saved::default();
        let mut server = Server {
            commands: Arc::clone(&commands),
            saved: Arc::clone(&saved),
        };
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let config = Arc::new(server::Config {
                keys: vec![PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))],
                preferred,
                ..server::Config::default()
            });
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
                    send.send(socket.local_addr().unwrap().port()).unwrap();
                    server.run_on_socket(config, &socket).await
                })
        });
        Self {
            port: receive.recv().unwrap(),
            commands,
            saved,
        }
    }

    pub fn saved(&self) -> Vec<String> {
        self.saved.lock().unwrap().iter().cloned().collect()
    }

    pub fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }
}

struct Server {
    commands: Log,
    saved: Saved,
}

impl server::Server for Server {
    type Handler = Client;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Client {
        Client {
            commands: Arc::clone(&self.commands),
            saved: Arc::clone(&self.saved),
            channels: HashMap::new(),
        }
    }
}

struct Client {
    commands: Log,
    saved: Saved,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

/// The reply to one command: `tmsh save` prints a notice, `tmsh list` text.
fn run(command: &str, saved: &Saved) -> Result<String, String> {
    let save = |path: String| saved.lock().unwrap().insert(path);
    if let Some(rest) = command.strip_prefix("tmsh save sys config file ") {
        let name = rest.split(' ').next().unwrap();
        save(format!("/var/local/scf/{name}.scf"));
        save(format!("/var/local/scf/{name}.scf.tar"));
        Ok("Saving running configuration...\n".to_owned())
    } else if let Some(name) = command.strip_prefix("tmsh save sys ucs ") {
        save(format!("/var/local/ucs/{name}.ucs"));
        Ok("Saving active configuration...\n".to_owned())
    } else {
        shell(command)
    }
}

impl server::Handler for Client {
    type Error = Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Error> {
        Ok(if (user, password) == (USER, PASSWORD) {
            Auth::Accept
        } else {
            Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            }
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Error> {
        let command = String::from_utf8_lossy(command).into_owned();
        session.channel_success(channel)?;
        match run(&command, &self.saved) {
            Ok(output) => {
                session.data(channel, output)?;
                session.exit_status_request(channel, 0)?;
            }
            Err(message) => {
                session.extended_data(channel, 1, message)?;
                session.exit_status_request(channel, 1)?;
            }
        }
        self.commands.lock().unwrap().push(command);
        session.eof(channel)?;
        session.close(channel)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Error> {
        assert_eq!(name, "sftp");
        let stream = self.channels.remove(&channel).unwrap().into_stream();
        session.channel_success(channel)?;
        let files = Files {
            saved: Arc::clone(&self.saved),
            open: Vec::new(),
        };
        russh_sftp::server::run(stream, files).await;
        Ok(())
    }
}

/// Serves the artefacts that `tmsh save` wrote.
struct Files {
    saved: Saved,
    open: Vec<u8>,
}

impl russh_sftp::server::Handler for Files {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn init(&mut self, _: u32, _: HashMap<String, String>) -> Result<Version, StatusCode> {
        Ok(Version::new())
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusCode> {
        if !self.saved.lock().unwrap().contains(&path) {
            return Err(StatusCode::NoSuchFile);
        }
        Ok(Attrs {
            id,
            attrs: FileAttributes::default(),
        })
    }

    async fn remove(&mut self, id: u32, path: SftpString) -> Result<Status, StatusCode> {
        if !self.saved.lock().unwrap().remove(&path) {
            return Err(StatusCode::NoSuchFile);
        }
        Ok(done(id))
    }

    async fn open(
        &mut self,
        id: u32,
        path: SftpString,
        _: OpenFlags,
        _: FileAttributes,
    ) -> Result<Handle, StatusCode> {
        if !self.saved.lock().unwrap().contains(&path) {
            return Err(StatusCode::NoSuchFile);
        }
        self.open = if path.starts_with("/var/local/scf/") {
            super::CHECKOUT.as_bytes().to_vec()
        } else if path.starts_with("/var/local/ucs/") {
            checkout_ucs()
        } else {
            return Err(StatusCode::NoSuchFile);
        };
        Ok(Handle {
            id,
            handle: path.into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        _: SftpHandle,
        offset: u64,
        length: u32,
    ) -> Result<Data, StatusCode> {
        let start = usize::try_from(offset).unwrap();
        let Some(rest) = self.open.get(start..).filter(|rest| !rest.is_empty()) else {
            return Err(StatusCode::Eof);
        };
        let length = usize::try_from(length).unwrap().min(rest.len());
        Ok(Data {
            id,
            data: rest[..length].to_vec(),
        })
    }

    async fn close(&mut self, id: u32, _: SftpHandle) -> Result<Status, StatusCode> {
        Ok(done(id))
    }
}

fn done(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}
