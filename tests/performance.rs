//! Bounded-work timing tests for the Rust parser.
//!
//! Each shape is measured at n and 8n with n chosen to require at least 5 ms
//! of parse work. The expected bound is t(8n) <= 32 * t(n). The variable
//! expansion shape is currently super-linear and is pinned as finding 39.
//!
//! Host speed: when n reaches its cap still under the 5 ms floor, n and 8n are
//! both timed as the sum of k runs, k doubling until the n sum meets the floor,
//! so a fast host never accepts a sub-floor timing and the ratio keeps its meaning.

#![forbid(unsafe_code)]

use libucl_rs::parser::Parser;
use std::hint::black_box;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
enum Shape {
    DeepNesting,
    RepeatedKeys,
    LongString,
    ManyVariables,
}

impl Shape {
    fn name(self) -> &'static str {
        match self {
            Shape::DeepNesting => "deep_nesting",
            Shape::RepeatedKeys => "repeated_keys",
            Shape::LongString => "long_string",
            Shape::ManyVariables => "many_variables",
        }
    }

    fn initial_n(self) -> usize {
        match self {
            Shape::DeepNesting => 4_000,
            Shape::RepeatedKeys => 50_000,
            Shape::LongString => 2_000_000,
            Shape::ManyVariables => 1_500,
        }
    }

    fn max_n(self) -> usize {
        match self {
            Shape::DeepNesting => 250_000,
            Shape::RepeatedKeys => 5_000_000,
            Shape::LongString => 100_000_000,
            Shape::ManyVariables => 12_000,
        }
    }

    fn build(self, n: usize) -> (Vec<(String, String)>, Vec<u8>) {
        match self {
            Shape::DeepNesting => (Vec::new(), deep_nesting(n)),
            Shape::RepeatedKeys => (Vec::new(), repeated_keys(n)),
            Shape::LongString => (Vec::new(), long_string(n)),
            Shape::ManyVariables => many_variables(n),
        }
    }
}

/// `n` repetitions of a depth-14 array, total depth 15 (within the limit 16).
fn deep_nesting(n: usize) -> Vec<u8> {
    let inner = format!("{}1{}", "[".repeat(14), "]".repeat(14));
    let mut out = String::with_capacity(2 + n * (inner.len() + 1));
    out.push('[');
    for index in 0..n {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&inner);
    }
    out.push(']');
    out.into_bytes()
}

fn repeated_keys(n: usize) -> Vec<u8> {
    let mut out = String::with_capacity(n * 4);
    for _ in 0..n {
        out.push_str("a=1;");
    }
    out.into_bytes()
}

fn long_string(n: usize) -> Vec<u8> {
    let mut out = String::with_capacity(n + 5);
    out.push_str("s=\"");
    out.push_str(&"x".repeat(n));
    out.push_str("\";");
    out.into_bytes()
}

fn many_variables(n: usize) -> (Vec<(String, String)>, Vec<u8>) {
    let vars: Vec<(String, String)> = (0..n)
        .map(|index| (format!("V{index:08}"), "x".to_string()))
        .collect();
    let mut input = String::new();
    for index in 0..n {
        input.push_str(&format!("k{index}=$V{index:08};\n"));
    }
    (vars, input.into_bytes())
}

fn measure_once(vars: &[(String, String)], input: &[u8]) -> Duration {
    let start = Instant::now();
    let mut parser = Parser::new(true, true);
    for (name, value) in vars {
        parser.register_variable(name.clone(), value.clone());
    }
    let parsed = parser.parse(input);
    let elapsed = start.elapsed();
    let object = parsed.expect("bounded-work input must parse");
    black_box(object);
    elapsed
}

const FLOOR: Duration = Duration::from_millis(5);
const MAX_BATCH: usize = 1 << 16;

/// Best of `repeats` timings, each the sum of `batch` parses.
fn best_time(vars: &[(String, String)], input: &[u8], batch: usize, repeats: usize) -> Duration {
    (0..repeats)
        .map(|_| {
            (0..batch)
                .map(|_| measure_once(vars, input))
                .sum::<Duration>()
        })
        .min()
        .unwrap()
}

/// Doubles `batch` from 1 until the n timing meets FLOOR; 8n uses the same batch.
fn time_at_floor(vars: &[(String, String)], input: &[u8]) -> (usize, Duration) {
    let mut batch = 1;
    loop {
        let t = best_time(vars, input, batch, 3);
        if t >= FLOOR {
            return (batch, t);
        }
        assert!(
            batch < MAX_BATCH,
            "batch {batch} still under {FLOOR:?}: timer broken?"
        );
        batch *= 2;
    }
}

fn calibrated(shape: Shape) -> (usize, Vec<(String, String)>, Vec<u8>) {
    let mut n = shape.initial_n();
    loop {
        let (vars, input) = shape.build(n);
        let elapsed = best_time(&vars, &input, 1, 2);
        if elapsed >= Duration::from_millis(6) || n >= shape.max_n() {
            return (n, vars, input);
        }
        n *= 2;
    }
}

/// The timing tests share one lock: run in parallel they load each other and
/// skew t(8n)/t(n) (az1 loaded, 2 threads: up to 37.8; serial: at most 18.9).
static TIMING: Mutex<()> = Mutex::new(());

fn run_linear_shape(shape: Shape) {
    let _serial = TIMING.lock().unwrap_or_else(|e| e.into_inner());
    let (n, vars, input) = calibrated(shape);
    let (batch, t_n) = time_at_floor(&vars, &input);
    assert!(
        t_n >= FLOOR,
        "{}: n={n} must require at least 5ms, got {:.3}ms",
        shape.name(),
        t_n.as_secs_f64() * 1e3
    );
    let (vars_8n, input_8n) = shape.build(n * 8);
    let t_8n = best_time(&vars_8n, &input_8n, batch, 3);
    let ratio = t_8n.as_secs_f64() / t_n.as_secs_f64();
    println!(
        "bounded-work shape={} n={} batch={} t_n_us={:.0} t_8n_us={:.0} ratio={:.2}",
        shape.name(),
        n,
        batch,
        t_n.as_secs_f64() * 1e6,
        t_8n.as_secs_f64() * 1e6,
        ratio
    );
    assert!(
        t_8n <= t_n * 32,
        "{} bounded-work violated: t(8n)/t(n)={ratio:.2} > 32 (n={n}, t_n={:.3}ms, t_8n={:.3}ms)",
        shape.name(),
        t_n.as_secs_f64() * 1e3,
        t_8n.as_secs_f64() * 1e3
    );
}

#[test]
fn bounded_work() {
    for shape in [Shape::DeepNesting, Shape::RepeatedKeys, Shape::LongString] {
        run_linear_shape(shape);
    }
}

#[test]
fn finding_39_many_variables_superlinear() {
    run_linear_shape(Shape::ManyVariables);
}
