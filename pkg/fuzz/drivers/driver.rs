// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//! Runs a Rust fuzz target with the compiler alone: it stands in for the
//! libfuzzer-sys crate, so a target written for cargo-fuzz runs as it is and
//! nothing has to be downloaded. The compiler's own coverage counters say
//! which inputs reach new code.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::panic;
use std::time::{Duration, Instant};

/// What a target may answer with.
pub enum Corpus {
    Keep,
    Reject,
}

pub trait Answer {
    fn keep(self) -> bool;
}
impl Answer for () {
    fn keep(self) -> bool {
        true
    }
}
impl Answer for Corpus {
    fn keep(self) -> bool {
        matches!(self, Corpus::Keep)
    }
}

#[macro_export]
macro_rules! fuzz_target {
    (init: $init:expr, |$b:ident $(: &[u8])?| $body:expr) => {
        $crate::fuzz_target!(@ {$init;}, $b, (), $body);
    };
    (|$b:ident $(: &[u8])?| $body:expr) => {
        $crate::fuzz_target!(@ {}, $b, (), $body);
    };
    (|$b:ident $(: &[u8])?| -> $r:ty $body:block) => {
        $crate::fuzz_target!(@ {}, $b, $r, $body);
    };
    (@ $init:block, $b:ident, $r:ty, $body:expr) => {
        fn kestiro_target($b: &[u8]) -> bool {
            fn go($b: &[u8]) -> $r {
                $body
            }
            $crate::Answer::keep(go($b))
        }
        #[no_mangle]
        pub extern "C" fn main(_argc: i32, _argv: *const *const u8) -> i32 {
            $init
            $crate::start(kestiro_target)
        }
    };
}

static mut COUNTERS: Vec<(usize, usize)> = Vec::new();

#[no_mangle]
pub extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8) {
    unsafe {
        let all = &mut *std::ptr::addr_of_mut!(COUNTERS);
        let r = (start as usize, stop as usize);
        if r.0 < r.1 && !all.contains(&r) {
            all.push(r);
        }
    }
}
#[no_mangle]
pub extern "C" fn __sanitizer_cov_pcs_init(_start: *const usize, _stop: *const usize) {}

fn regions() -> Vec<&'static mut [u8]> {
    unsafe {
        (*std::ptr::addr_of!(COUNTERS)).iter().map(|(a, b)| std::slice::from_raw_parts_mut(*a as *mut u8, b - a)).collect()
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn to(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const BYTES: &[u8] = &[0, 1, 0x7f, 0x80, 0xff, b' ', b'\n', b'"', b'\'', b'\\', b'[', b'{', b'(', b'<', b'-', b'0', b'9', b',', b':', b'='];
const NUMBERS: &[&str] = &["0", "-1", "255", "256", "65536", "2147483648", "4294967296", "18446744073709551616", "1e999"];
const MAX: usize = 4096;

fn mutate(r: &mut Rng, base: &[u8], corpus: &[Vec<u8>], dict: &[Vec<u8>]) -> Vec<u8> {
    let mut d = base.to_vec();
    for _ in 0..1 + r.to(4) {
        let at = r.to(d.len() + 1);
        match r.to(11) {
            0 if !d.is_empty() => {
                let i = r.to(d.len());
                d[i] ^= 1 << r.to(8);
            }
            1 if !d.is_empty() => {
                let i = r.to(d.len());
                d[i] = BYTES[r.to(BYTES.len())];
            }
            2 => {
                for _ in 0..1 + r.to(8) {
                    let b = r.next() as u8;
                    d.insert(at, b);
                }
            }
            3 if !d.is_empty() => {
                let a = r.to(d.len());
                let b = (a + 1 + r.to(16)).min(d.len());
                d.drain(a..b);
            }
            4 if !d.is_empty() => {
                let a = r.to(d.len());
                let b = (a + 1 + r.to(32)).min(d.len());
                let part = d[a..b].to_vec();
                d.splice(at..at, part);
            }
            5 | 6 if !dict.is_empty() => {
                let w = dict[r.to(dict.len())].clone();
                d.splice(at..at, w);
            }
            7 if !dict.is_empty() => {
                let w = &dict[r.to(dict.len())];
                for (i, b) in w.iter().enumerate() {
                    if at + i < d.len() {
                        d[at + i] = *b;
                    } else {
                        d.push(*b);
                    }
                }
            }
            8 if !corpus.is_empty() => {
                let o = &corpus[r.to(corpus.len())];
                let from = r.to(o.len() + 1);
                d.truncate(at);
                d.extend_from_slice(&o[from..]);
            }
            9 => {
                let n = NUMBERS[r.to(NUMBERS.len())].bytes().collect::<Vec<u8>>();
                let end = d[at..].iter().position(|b| !b.is_ascii_digit()).map_or(d.len(), |p| at + p);
                d.splice(at..end, n);
            }
            10 if r.to(40) == 0 => {
                let w = if dict.is_empty() || r.to(2) == 0 { vec![BYTES[r.to(BYTES.len())]] } else { dict[r.to(dict.len())].clone() };
                let many = w.repeat(1 + r.to(60000 / w.len().max(1)));
                d.splice(at..at, many);
                return d;
            }
            _ => {}
        }
    }
    d.truncate(MAX.max(base.len()));
    d
}

fn frames() -> Vec<String> {
    let all = std::backtrace::Backtrace::force_capture().to_string();
    let here = std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default();
    let (mut out, mut name) = (Vec::new(), String::new());
    for l in all.lines() {
        let l = l.trim();
        if let Some(place) = l.strip_prefix("at ") {
            let place = place.strip_prefix(&format!("{here}/")).or_else(|| place.strip_prefix("./")).unwrap_or(place);
            if !place.starts_with('/') && !place.contains(".kestiro-fuzz/") {
                let mut p: Vec<&str> = place.rsplitn(3, ':').collect();
                p.reverse();
                out.push(format!("  at {name} {}", p[..p.len().min(2)].join(":")));
            }
        } else if let Some((n, f)) = l.split_once(": ") {
            if n.parse::<u32>().is_ok() {
                name = f.replace(' ', "");
            }
        }
    }
    out
}

pub fn start(target: fn(&[u8]) -> bool) -> i32 {
    let args: Vec<String> = std::env::args().collect();
    let get = |n: usize| args.get(n).cloned().unwrap_or_default();
    panic::set_hook(Box::new(|info| {
        let msg = info.payload().downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| info.payload().downcast_ref::<String>().cloned()).unwrap_or_default();
        println!("KESTIRO-CRASH panic: {}", msg.replace('\n', " "));
        for f in frames() {
            println!("{f}");
        }
        println!("KESTIRO-CRASH-END");
    }));
    if get(1) == "replay" {
        let mut d = Vec::new();
        fs::File::open(get(2)).and_then(|mut f| f.read_to_end(&mut d)).expect("input");
        return if panic::catch_unwind(|| target(&d)).is_err() { 77 } else { 0 };
    }
    let (state, limit) = (get(2), Duration::from_secs(get(3).parse().unwrap_or(60)));
    let mut corpus: Vec<Vec<u8>> = Vec::new();
    let mut names: Vec<_> = fs::read_dir(format!("{state}/corpus")).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    names.sort();
    let mut todo: Vec<Vec<u8>> = names.iter().filter_map(|p| fs::read(p).ok()).collect();
    let list = |name: &str| -> Vec<Vec<u8>> { fs::read_to_string(format!("{state}/{name}")).unwrap_or_default().lines()
        .map(|l| (0..l.len() / 2).filter_map(|i| u8::from_str_radix(&l[2 * i..2 * i + 2], 16).ok()).collect()).filter(|w: &Vec<u8>| !w.is_empty()).collect() };
    let dict = list("dict");
    todo.push(Vec::new());
    todo.extend(list("first"));
    todo.extend(dict.iter().cloned());
    todo.reverse();
    let mut last = fs::File::create(format!("{state}/last")).expect("state folder");
    let mut maps: Vec<Vec<u8>> = regions().iter().map(|r| vec![0u8; r.len()]).collect();
    let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(1) | 1;
    let (mut r, begin, mut said, mut n, mut cov) = (Rng(seed), Instant::now(), Instant::now(), 0u64, 0usize);
    loop {
        let d = match todo.pop() {
            Some(d) => d,
            None => {
                let i = if r.to(3) == 0 { r.to(corpus.len()) } else { corpus.len().saturating_sub(1 + r.to(8.min(corpus.len()))) };
                let base = corpus.get(i).cloned().unwrap_or_default();
                mutate(&mut r, &base, &corpus, &dict)
            }
        };
        let _ = last.seek(SeekFrom::Start(0)).and_then(|_| last.write_all(&d)).and_then(|_| last.set_len(d.len() as u64));
        for m in regions() {
            m.fill(0);
        }
        let answer = panic::catch_unwind(|| target(&d));
        n += 1;
        let keep = match answer {
            Ok(k) => k,
            Err(_) => {
                let _ = fs::write(format!("{state}/art/crash-{n}"), &d);
                println!("#{n} cov: {cov}\nstat::number_of_executed_units: {n}");
                return 77;
            }
        };
        let mut fresh = false;
        for (m, seen) in regions().iter().zip(maps.iter_mut()) {
            for (c, s) in m.iter().zip(seen.iter_mut()) {
                if *c != 0 {
                    let b = 1u8 << (7 - c.leading_zeros());
                    if *s & b == 0 {
                        cov += (*s == 0) as usize;
                        *s |= b;
                        fresh = true;
                    }
                }
            }
        }
        if (fresh && keep) || corpus.is_empty() {
            let _ = fs::write(format!("{state}/corpus/in-{}-{n}", std::process::id()), &d);
            corpus.push(d);
        }
        if n % 64 == 0 && said.elapsed() > Duration::from_secs(2) {
            said = Instant::now();
            println!("#{n} cov: {cov}");
        }
        if n % 64 == 0 && begin.elapsed() > limit {
            break;
        }
    }
    println!("#{n} cov: {cov}\nstat::number_of_executed_units: {n}");
    0
}
