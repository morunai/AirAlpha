//! Built and run by test_interop_owly.py. Our C encoders against the sans-IO receiver of
//! owly-airdrop, and its encoders against our C decoders. Memory only.
use owly_airdrop::proto::{http, mdns, messages::*, plist, receiver::*, sender};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::sync::Arc;

type Send = extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
type Reply = extern "C" fn(*mut c_void, *mut u8, usize) -> usize;
unsafe extern "C" {
    fn interop_browse(out: *mut u8, cap: usize) -> usize;
    fn interop_learn(p: *const u8, n: usize) -> c_int;
    fn interop_resolve(out: *mut u8, cap: usize) -> usize;
    fn interop_peer(ip: *mut u8, port: *mut u16, flags: *mut u32) -> c_int;
    #[allow(clippy::too_many_arguments)]
    fn interop_transfer(name: *const c_char, jpeg: *const u8, n: usize, split: usize,
                        ctx: *mut c_void, send: Send, reply: Reply, receiver: *mut c_char,
                        status: *mut c_int) -> c_int;
}

const NAME: &str = "J\u{fc}rgen\u{2019}s iPhone \u{1f600}";

struct Phone {
    connection: Connection,
    accept: bool,
    replies: Vec<u8>,
    sent: Vec<Vec<u8>>, // one per request
    fresh: bool,
    ask: Option<AskRequest>,
    file: Option<String>,
    photo: Vec<u8>,
    complete: bool,
}

impl Phone {
    fn new(accept: bool) -> Self {
        Phone { connection: Connection::new(Arc::new(Config::new(NAME))), accept,
                replies: vec![], sent: vec![], fresh: true, ask: None, file: None, photo: vec![],
                complete: false }
    }
    fn run(&mut self) {
        while let Some(event) = self.connection.poll() {
            match event {
                Event::Transmit(b) => self.replies.extend(b),
                Event::Ask(ask) => {
                    self.ask = Some(ask);
                    if self.accept { self.connection.accept() } else { self.connection.decline() }
                }
                Event::CreateFile(path) => assert!(self.file.replace(path.to_string()).is_none()),
                Event::Data(d) => self.photo.extend(d),
                Event::UploadComplete => {
                    self.complete = true;
                    self.connection.finish_upload(Ok(()));
                }
                Event::UploadFailed(e) => panic!("owly: {e}"),
                _ => {}
            }
        }
    }
}

extern "C" fn send(ctx: *mut c_void, p: *const u8, n: usize) -> c_int {
    let (phone, bytes) = unsafe { (&mut *(ctx as *mut Phone), std::slice::from_raw_parts(p, n)) };
    if std::mem::take(&mut phone.fresh) { phone.sent.push(vec![]) }
    phone.sent.last_mut().unwrap().extend(bytes);
    phone.connection.receive(bytes);
    phone.run();
    0
}

extern "C" fn reply(ctx: *mut c_void, out: *mut u8, cap: usize) -> usize {
    let phone = unsafe { &mut *(ctx as *mut Phone) };
    phone.fresh = true;
    let bytes = std::mem::take(&mut phone.replies);
    assert!(bytes.len() <= cap);
    unsafe { out.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
    bytes.len()
}

fn transfer(name: &str, jpeg: &[u8], split: usize, accept: bool) -> (Phone, c_int, c_int) {
    let mut phone = Phone::new(accept);
    let (file, mut got, mut status) = (CString::new(name).unwrap(), [0; 256], 0);
    let line = unsafe {
        interop_transfer(file.as_ptr(), jpeg.as_ptr(), jpeg.len(), split,
                         &mut phone as *mut Phone as *mut c_void, send, reply,
                         got.as_mut_ptr(), &mut status)
    };
    assert_eq!(unsafe { CStr::from_ptr(got.as_ptr()) }.to_str().unwrap(), NAME);
    (phone, line, status)
}

fn discovery() {
    let service = mdns::Service { instance: "3fa9c01b22de".into(), host: "phone".into(),
                                  port: 8771, flags: 0x3fb, addr: "fe80::1234".parse().unwrap() };
    let mut buf = [0; 512];
    let n = unsafe { interop_browse(buf.as_mut_ptr(), buf.len()) };
    let query = mdns::Message::decode(&buf[..n]).unwrap();
    assert!(!query.response && query.questions.len() == 1 && query.questions[0].unicast);
    assert_eq!(query.questions[0].name, mdns::Name::service());
    assert!(service.answer(&query, false).is_some());
    // One record at a time, so that our follow-up queries are needed as well.
    let records = service.records();
    let learn = |r: &[mdns::Record]| {
        let m = mdns::Message { response: true, answers: r.to_vec(), ..Default::default() }.encode();
        assert_eq!(unsafe { interop_learn(m.as_ptr(), m.len()) }, 0);
    };
    learn(&records[..1]);
    for (types, part) in [(vec![33, 16], &records[1..3]), (vec![28], &records[3..])] {
        let n = unsafe { interop_resolve(buf.as_mut_ptr(), buf.len()) };
        let query = mdns::Message::decode(&buf[..n]).unwrap();
        assert_eq!(query.questions.iter().map(|q| q.qtype).collect::<Vec<_>>(), types);
        assert!(service.answer(&query, false).is_some());
        learn(part);
    }
    let (mut ip, mut port, mut flags) = ([0; 16], 0, 0);
    assert_eq!(unsafe { interop_peer(ip.as_mut_ptr(), &mut port, &mut flags) }, 1);
    assert_eq!((ip, port, flags), (service.addr.octets(), 8771, 0x3fb));
    // Everything at once, then withdrawn.
    unsafe { interop_browse(buf.as_mut_ptr(), buf.len()) };
    let m = service.announcement();
    assert_eq!(unsafe { interop_learn(m.as_ptr(), m.len()) }, 0);
    assert_eq!(unsafe { interop_peer(ip.as_mut_ptr(), &mut port, &mut flags) }, 1);
    let m = service.goodbye();
    assert_eq!(unsafe { interop_learn(m.as_ptr(), m.len()) }, 0);
    assert_eq!(unsafe { interop_resolve(buf.as_mut_ptr(), buf.len()) }, 0);
    println!("PASS discovery");
}

/// "path: type" of every key, with the bodies of both /Ask forms flattened.
fn shape(value: &plist::Value, at: &str, out: &mut BTreeSet<String>) {
    use plist::Value::*;
    let kind = match value {
        Bool(_) => "bool", Integer(_) => "int", Data(_) => "data", String(_) => "string",
        Array(a) => { a.iter().for_each(|v| shape(v, &format!("{at}[]"), out)); "array" }
        Dict(d) => { d.iter().for_each(|(k, v)| shape(v, &format!("{at}/{k}"), out)); "dict" }
        _ => "other",
    };
    out.insert(format!("{at}: {kind}"));
}

fn parts(request: &[u8]) -> (BTreeSet<String>, BTreeSet<String>) {
    let (head, n) = http::parse_request(request, &Default::default()).unwrap().unwrap();
    let headers = head.headers.iter().filter(|(k, _)| *k != "Content-Length")
        .map(|(k, v)| format!("{k}: {v}")).collect();
    let mut keys = BTreeSet::new();
    if head.target != "/Upload" {
        shape(&plist::from_bytes(&request[n..], &Default::default()).unwrap(), "", &mut keys);
    }
    (headers, keys)
}

/// What we and the sender of owly do differently for the same photo. A change here needs a
/// look at the protocol, so it must be one of `known`.
fn compare(what: &str, ours: &[u8], owly: &[u8], known: &[&str]) {
    let ((h1, k1), (h2, k2)) = (parts(ours), parts(owly));
    let only = |sign, a: &BTreeSet<String>, b: &BTreeSet<String>| {
        a.difference(b).map(|s| format!("{sign} {s}")).collect::<Vec<_>>()
    };
    for d in [only("+", &h1, &h2), only("-", &h2, &h1), only("+", &k1, &k2), only("-", &k2, &k1)].concat() {
        println!("  {what} {d}");
        assert!(known.contains(&d.as_str()), "new difference in {what}: {d}");
    }
}

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).unwrap());
    discovery();
    const BLOCK: usize = 128 << 10;
    // The JPEG starts 169 bytes into the archive, which has 256 bytes besides it.
    let mut sizes = vec![1, 2, 255, 256, 257, 4096, 65536, 20_000_000, 20 << 20];
    for edge in [4096, 65536, BLOCK, 2 * BLOCK, 8 * BLOCK] {
        for overhead in [0, 169, 256] {
            sizes.extend([edge - overhead - 1, edge - overhead, edge - overhead + 1]);
        }
    }
    let noise: Vec<u8> = (0..20u32 << 20).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    for (i, &size) in sizes.iter().enumerate() {
        let name = "DSC01234.JPG";
        let (phone, line, status) = transfer(name, &noise[..size], [1, 7, 20_000][i % 3], true);
        assert_eq!((line, status), (0, 200), "{size} bytes");
        assert!(phone.complete && phone.photo == noise[..size], "{size} bytes");
        assert_eq!(phone.file.as_deref(), Some(name));
        let ask = phone.ask.unwrap();
        let Offer::Files(files) = &ask.offer else { panic!() };
        assert_eq!(files[..], [AskFile { name: name.into(), file_type: sender::uti(name, false).into(),
                                         size: Some(size as u64), bom_path: format!("./{name}"),
                                         is_directory: false }]);
        assert_eq!(ask.transfer_id.as_deref(), Some("01234567-89AB-4DEF-8123-456789ABCDEF"));
        assert_eq!(ask.transfer_type.as_deref(), Some("files"));
        if size == 2 * BLOCK {
            for (part, bytes) in ["discover", "ask", "upload"].iter().zip(&phone.sent) {
                std::fs::write(out.join(part), bytes).unwrap();
            }
            std::fs::write(out.join("photo"), &phone.photo).unwrap();
            let mut config = sender::Config::new("AirAlpha", "0123456789ab");
            config.model_name = "ILCE-6700".into();
            let host = ["+ Host: [fe80::1]:8770", "+ Accept: */*", "+ Accept-Language: en-us"];
            compare("/Discover", &phone.sent[0], &sender::discover_request(), &host);
            compare("/Ask", &phone.sent[1],
                    &sender::ask_request(&config, ask.transfer_id.as_deref().unwrap(), &ask.offer),
                    &[&host[..], &["+ /Files[]/ConvertMediaFormats: int",
                                   "- /Files[]/ShouldConvertMediaFormats: bool",
                                   "- /Items: array"]].concat());
            use owly_airdrop::proto::archive::compress::Compressor;
            compare("/Upload", &phone.sent[2],
                    &sender::upload_head(ask.transfer_id.as_deref().unwrap(), Compressor::DvZip, 1),
                    &[host[0], "+ Transfer-Encoding: chunked", "+ TotalBytes: 262668",
                      "+ TotalBytes: 262144", "- TotalBytes: 0"]);
        }
    }
    println!("PASS {} sizes, each JPEG identical", sizes.len());
    for name in ["a.jpg", &format!("{}.jpg", "n".repeat(57))] {
        let (phone, line, _) = transfer(name, &noise[..BLOCK], 1, true);
        assert!(line == 0 && phone.complete && phone.photo == noise[..BLOCK]);
        assert_eq!(phone.file.as_deref(), Some(name));
    }
    let (phone, line, status) = transfer("a.jpg", &noise[..9], 1, false);
    assert!(line != 0 && status == 401 && phone.sent.len() == 2, "declined, nothing uploaded");
    println!("PASS names and decline");
}
