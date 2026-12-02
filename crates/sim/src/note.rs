//! Text notes on the canvas: free text for instructions or labels, saved
//! with the topology. They take no part in the simulation.

use crate::topology::Topology;
use serde::{Deserialize, Serialize};

pub type NoteId = u32;

/// Longest note text kept, in characters.
pub const NOTE_TEXT_LIMIT: usize = 4000;
pub const NOTE_MIN_SIZE: f64 = 48.0;
pub const NOTE_MAX_SIZE: f64 = 1200.0;

/// Colours a note can take. The web client draws each one (see the
/// `.note-color-*` rules in app.css); anything else becomes the default.
pub const NOTE_COLORS: &[&str] = &["yellow", "orange", "pink", "purple", "blue", "green", "gray", "white"];

fn default_color() -> String {
    NOTE_COLORS[0].to_string()
}

fn clean_color(color: &str) -> String {
    if NOTE_COLORS.contains(&color) { color.to_string() } else { default_color() }
}

/// A note box. `x`, `y` is its top-left corner.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Note {
    pub id: NoteId,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub text: String,
    /// One of `NOTE_COLORS`. Notes saved before colours existed are yellow.
    #[serde(default = "default_color")]
    pub color: String,
}

/// Where a note sits and how big it is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NoteFrame {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

fn clean_text(text: &str) -> String {
    text.chars().take(NOTE_TEXT_LIMIT).collect()
}

fn clamp_size(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(NOTE_MIN_SIZE, NOTE_MAX_SIZE)
    } else {
        NOTE_MIN_SIZE
    }
}

impl Topology {
    pub fn add_note(&mut self, x: f64, y: f64, w: f64, h: f64, text: &str) -> NoteId {
        let id = self.next_note_id;
        self.next_note_id += 1;
        let note = Note { id, x, y, w: clamp_size(w), h: clamp_size(h), text: clean_text(text), color: default_color() };
        self.notes.insert(id, note);
        self.mark_dirty();
        id
    }

    /// Removes a note and returns it (for undo).
    pub fn take_note(&mut self, id: NoteId) -> Option<Note> {
        let note = self.notes.remove(&id)?;
        self.mark_dirty();
        Some(note)
    }

    /// Puts back a removed note under its old id.
    pub fn put_note(&mut self, note: Note) -> Option<NoteId> {
        if self.notes.contains_key(&note.id) {
            return None;
        }
        let id = note.id;
        self.next_note_id = self.next_note_id.max(id + 1);
        self.notes.insert(id, note);
        self.mark_dirty();
        Some(id)
    }

    /// Replaces a note's text and returns the old text.
    pub fn set_note_text(&mut self, id: NoteId, text: &str) -> Option<String> {
        let note = self.notes.get_mut(&id)?;
        let old = std::mem::replace(&mut note.text, clean_text(text));
        self.mark_dirty();
        Some(old)
    }

    /// Changes a note's colour and returns the old one.
    pub fn set_note_color(&mut self, id: NoteId, color: &str) -> Option<String> {
        let note = self.notes.get_mut(&id)?;
        let old = std::mem::replace(&mut note.color, clean_color(color));
        self.mark_dirty();
        Some(old)
    }

    /// Moves or resizes a note and returns its old frame.
    pub fn set_note_frame(&mut self, id: NoteId, frame: NoteFrame) -> Option<NoteFrame> {
        let note = self.notes.get_mut(&id)?;
        let old = NoteFrame { x: note.x, y: note.y, w: note.w, h: note.h };
        note.x = frame.x;
        note.y = frame.y;
        note.w = clamp_size(frame.w);
        note.h = clamp_size(frame.h);
        self.mark_dirty();
        Some(old)
    }

    pub fn note(&self, id: NoteId) -> Option<&Note> {
        self.notes.get(&id)
    }

    pub fn notes(&self) -> impl Iterator<Item = &Note> {
        self.notes.values()
    }
}
