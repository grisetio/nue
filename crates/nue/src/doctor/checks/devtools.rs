use crate::doctor::Probe;
use crate::doctor::backend::{Endpoint, Invocation, Session};
use serde_json::{Value as Json, json};
use std::path::Path;
use std::time::{Duration, Instant};

const REPLY_TIMEOUT: Duration = Duration::from_secs(20);
const EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const PREPARE_PAGE: &str = r#"
new Promise(resolve => {
    document.body.innerHTML = '<button style="position:fixed;left:0;top:0;width:120px;height:60px">Click</button>';
    document.querySelector('button').onclick = event => { if (event.isTrusted) document.title = 'clicked' };
    requestAnimationFrame(() => requestAnimationFrame(() => resolve(true)));
    setTimeout(() => resolve(false), 3000);
})"#;
const READ_TITLE: &str = "document.title";
const CLICK_X: u32 = 50;
const CLICK_Y: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserKind {
    Full,
    HeadlessShell,
}

pub fn exercise_browser(probe: &Probe, program: &Path, kind: BrowserKind) -> Result<(), String> {
    let profile = probe
        .backend
        .scratch(None)
        .map_err(|error| format!("cannot create a browser profile: {error}"))?;
    let headless = match kind {
        BrowserKind::Full => Some("--headless=new"),
        BrowserKind::HeadlessShell => None,
    };
    let arguments = [
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--use-mock-keychain",
        "--password-store=basic",
        "--remote-debugging-pipe",
    ]
    .into_iter()
    .chain(headless)
    .map(str::to_owned)
    .chain([format!("--user-data-dir={}", profile.text())]);
    let launch = Invocation::new(program.to_string_lossy(), arguments);
    let session = probe.backend.connect(&Endpoint::DevToolsPipe(launch))?;
    Browser::new(session).click_a_button()
}

struct Browser {
    session: Box<dyn Session>,
    page: Option<String>,
    last_id: u64,
}

impl Browser {
    fn new(session: Box<dyn Session>) -> Self {
        Self {
            session,
            page: None,
            last_id: 0,
        }
    }

    fn click_a_button(mut self) -> Result<(), String> {
        let target = self.call("Target.createTarget", json!({"url": "about:blank"}))?;
        let attached = self.call(
            "Target.attachToTarget",
            json!({"targetId": target["targetId"], "flatten": true}),
        )?;
        let page = attached["sessionId"]
            .as_str()
            .ok_or("the browser returned no page session")?;
        self.page = Some(page.to_owned());

        let frames = self.evaluate(PREPARE_PAGE)?;
        if frames != json!(true) {
            return Err("fewer than two animation frames in 3s".to_owned());
        }
        for event in ["mousePressed", "mouseReleased"] {
            self.call(
                "Input.dispatchMouseEvent",
                json!({
                    "type": event,
                    "x": CLICK_X,
                    "y": CLICK_Y,
                    "button": "left",
                    "clickCount": 1,
                }),
            )?;
        }
        if self.evaluate(READ_TITLE)? != json!("clicked") {
            return Err("the button did not receive a trusted click".to_owned());
        }
        self.page = None;
        self.call("Browser.close", json!({}))?;
        self.session.finish(EXIT_TIMEOUT)
    }

    fn evaluate(&mut self, expression: &str) -> Result<Json, String> {
        let reply = self.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "awaitPromise": true,
                "returnByValue": true,
            }),
        )?;
        if let Some(exception) = reply.get("exceptionDetails") {
            return Err(format!("the page raised {}", exception["text"]));
        }
        Ok(reply["result"]["value"].clone())
    }

    fn call(&mut self, method: &str, parameters: Json) -> Result<Json, String> {
        self.last_id += 1;
        let mut message = json!({"id": self.last_id, "method": method, "params": parameters});
        if let Some(page) = &self.page {
            message["sessionId"] = json!(page);
        }
        let describe = |reason: String| format!("{method}: {reason}");
        self.session.send(&message).map_err(describe)?;
        let deadline = Instant::now() + REPLY_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut reply = self.session.receive(left).map_err(describe)?;
            if reply["id"] != json!(self.last_id) {
                continue;
            }
            if let Some(error) = reply.get("error") {
                return Err(describe(format!(
                    "the browser replied {}",
                    error["message"]
                )));
            }
            return Ok(reply["result"].take());
        }
    }
}
