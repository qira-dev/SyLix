//! Virtual HID event queue, Accessibility Tree export (`AT-SPI`/`UIA`/`AccessibilityNodeInfo`/`AXUIElement`),
//! and virtual-clock-locked null audio sink (`S11`, `S12`, `docs/04`).

use std::collections::VecDeque;

/// Synthetic headless HID input events (`S11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HidEvent {
    MouseMove { x: i32, y: i32 },
    MouseClick { x: i32, y: i32, button: u8 },
    KeyPress { scancode: u16, down: bool },
}

/// Deterministic FIFO queue for synthetic HID events (`S11`).
#[derive(Default)]
pub struct HidQueue {
    events: VecDeque<HidEvent>,
}

impl HidQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, ev: HidEvent) {
        self.events.push_back(ev);
    }

    pub fn pop(&mut self) -> Option<HidEvent> {
        self.events.pop_front()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// Cross-platform Accessibility Tree export target (`S11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum A11yBackend {
    AtSpi,
    Uia,
    AccessibilityNodeInfo,
    AxUiElement,
}

impl A11yBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AtSpi => "at_spi",
            Self::Uia => "uia",
            Self::AccessibilityNodeInfo => "accessibility_node_info",
            Self::AxUiElement => "ax_ui_element",
        }
    }
}

/// Headless Accessibility Tree node (`S11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A11yNode {
    pub id: u32,
    pub role: String,
    pub label: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl A11yNode {
    /// Serializes a node into structured JSON suitable for headless automation agents.
    #[must_use]
    pub fn to_json(&self, backend: A11yBackend) -> String {
        format!(
            "{{\"backend\":\"{}\",\"id\":{},\"role\":\"{}\",\"label\":\"{}\",\"bounds\":[{},{},{},{}]}}",
            backend.as_str(),
            self.id,
            self.role,
            self.label,
            self.x,
            self.y,
            self.width,
            self.height
        )
    }
}

/// Virtual-clock-locked deterministic null audio sink (`S12`).
/// Zero host audio device access, zero external codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NullAudioSink {
    pub sample_rate_hz: u32,
    pub frames_consumed: u64,
    last_clock_ns: u64,
}

impl NullAudioSink {
    #[must_use]
    pub const fn new(sample_rate_hz: u32, start_clock_ns: u64) -> Self {
        Self {
            sample_rate_hz,
            frames_consumed: 0,
            last_clock_ns: start_clock_ns,
        }
    }

    /// Advances consumed frames strictly from virtual clock progression (deterministic replay).
    pub fn sync_to_clock(&mut self, now_ns: u64) -> u64 {
        if now_ns <= self.last_clock_ns {
            return 0;
        }
        let delta_ns = now_ns - self.last_clock_ns;
        let frames = delta_ns.saturating_mul(u64::from(self.sample_rate_hz)) / 1_000_000_000;
        if frames > 0 {
            self.frames_consumed = self.frames_consumed.saturating_add(frames);
            let consumed_ns = frames.saturating_mul(1_000_000_000) / u64::from(self.sample_rate_hz);
            self.last_clock_ns = self.last_clock_ns.saturating_add(consumed_ns);
        }
        frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hid_click_and_a11y_tree_dump() {
        let mut q = HidQueue::new();
        q.push(HidEvent::MouseClick {
            x: 120,
            y: 48,
            button: 1,
        });
        assert_eq!(q.len(), 1);
        assert_eq!(
            q.pop(),
            Some(HidEvent::MouseClick {
                x: 120,
                y: 48,
                button: 1,
            })
        );
        assert!(q.is_empty());

        let node = A11yNode {
            id: 7,
            role: "button".to_string(),
            label: "Run".to_string(),
            x: 100,
            y: 30,
            width: 80,
            height: 36,
        };
        let json = node.to_json(A11yBackend::AtSpi);
        assert!(json.contains("\"backend\":\"at_spi\""));
        assert!(json.contains("\"label\":\"Run\""));
    }

    #[test]
    fn clock_determinism_and_null_audio() {
        let mut sink = NullAudioSink::new(48_000, 0);
        assert_eq!(sink.sync_to_clock(1_000_000_000), 48_000);
        assert_eq!(sink.frames_consumed, 48_000);
        assert_eq!(sink.sync_to_clock(1_500_000_000), 24_000);
        assert_eq!(sink.frames_consumed, 72_000);
        // Backwards clock does not corrupt sample counter.
        assert_eq!(sink.sync_to_clock(1_000_000_000), 0);
    }
}
