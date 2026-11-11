use std::collections::HashMap;
use std::fmt::Write;
use std::sync::Mutex;

#[derive(Default)]
pub struct Metrics {
    requests: Mutex<HashMap<RequestKey, u64>>,
    hits: Mutex<HashMap<HitKey, u64>>,
}

#[derive(Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct RequestKey {
    host: String,
    mode: &'static str,
    decision: &'static str,
}

#[derive(Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct HitKey {
    host: String,
    rule: u32,
    name: String,
}

impl Metrics {
    pub fn record_request(&self, host: &str, mode: &'static str, decision: &'static str) {
        let key = RequestKey {
            host: host.to_owned(),
            mode,
            decision,
        };
        let mut map = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(key).or_insert(0) += 1;
    }

    pub fn record_hit(&self, host: &str, rule: u32, name: &str) {
        let key = HitKey {
            host: host.to_owned(),
            rule,
            name: name.to_owned(),
        };
        let mut map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(key).or_insert(0) += 1;
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP waf_requests_total Requests evaluated by the WAF.\n");
        out.push_str("# TYPE waf_requests_total counter\n");
        let mut requests: Vec<(RequestKey, u64)> = {
            let map = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            map.iter().map(|(k, v)| (k.clone(), *v)).collect()
        };
        requests.sort();
        for (k, v) in &requests {
            let _ = writeln!(
                out,
                "waf_requests_total{{host=\"{}\",mode=\"{}\",decision=\"{}\"}} {}",
                escape(&k.host),
                k.mode,
                k.decision,
                v
            );
        }
        out.push_str("# HELP waf_rule_hits_total Rule hits recorded by the WAF.\n");
        out.push_str("# TYPE waf_rule_hits_total counter\n");
        let mut hits: Vec<(HitKey, u64)> = {
            let map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
            map.iter().map(|(k, v)| (k.clone(), *v)).collect()
        };
        hits.sort();
        for (k, v) in &hits {
            let _ = writeln!(
                out,
                "waf_rule_hits_total{{host=\"{}\",rule=\"{}\",name=\"{}\"}} {}",
                escape(&k.host),
                k.rule,
                escape(&k.name),
                v
            );
        }
        out
    }
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_sorted_counters() {
        let m = Metrics::default();
        m.record_request("b.example", "enforce", "allow");
        m.record_request("a.example", "enforce", "block");
        m.record_request("a.example", "enforce", "block");
        m.record_hit("a.example", 942100, "sqli-union");
        let text = m.render();
        let a = text
            .find("host=\"a.example\",mode=\"enforce\",decision=\"block\"} 2")
            .unwrap();
        let b = text
            .find("host=\"b.example\",mode=\"enforce\",decision=\"allow\"} 1")
            .unwrap();
        assert!(a < b);
        assert!(text.contains(
            "waf_rule_hits_total{host=\"a.example\",rule=\"942100\",name=\"sqli-union\"} 1"
        ));
    }

    #[test]
    fn escapes_label_values() {
        let m = Metrics::default();
        m.record_request("evil\"host", "enforce", "allow");
        assert!(m.render().contains("host=\"evil\\\"host\""));
    }
}
