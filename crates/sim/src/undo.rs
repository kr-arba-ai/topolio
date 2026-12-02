//! Undo and redo of canvas edits: adding, moving, resizing, renaming and deleting devices
//! and text notes, plugging and unplugging cables.
//!
//! Device configuration (CLI commands, PC IP settings) is not undone, the
//! same as in other network simulators; a device that is deleted and
//! brought back returns with the configuration it had when it was deleted.
//!
//! Each history entry is the operation that reverses an edit. Running it
//! returns the operation that reverses *it*, which goes on the other stack.

use crate::topology::{Link, Topology};
use crate::note::{Note, NoteFrame, NoteId};
use crate::{DeviceId, LinkId};

/// How many edits can be undone.
pub const UNDO_LIMIT: usize = 100;

#[derive(Debug)]
pub enum Op {
    /// Put back a deleted device (saved as JSON) with its cables and
    /// console scroll-back.
    PutDevice { device: serde_json::Value, links: Vec<Link>, console: String },
    TakeDevice { id: DeviceId },
    Move { id: DeviceId, x: f64, y: f64 },
    Resize { id: DeviceId, size: f64 },
    /// A device's canvas label (F2).
    Rename { id: DeviceId, name: String },
    PutNote { note: Note },
    TakeNote { id: NoteId },
    NoteText { id: NoteId, text: String },
    NoteFrame { id: NoteId, frame: NoteFrame },
    NoteColor { id: NoteId, color: String },
    PutLink { link: Link },
    TakeLink { id: LinkId },
    /// Several edits made at once (moving or deleting a multi-selection),
    /// undone and redone as one step.
    Group(Vec<Op>),
}

impl Topology {
    /// Runs an operation and returns the one that reverses it, or `None`
    /// when it no longer applies (e.g. the port was taken meanwhile).
    pub fn run_op(&mut self, op: Op) -> Option<Op> {
        match op {
            Op::PutDevice { device, links, console } => {
                self.put_device(device, links, console).map(|id| Op::TakeDevice { id })
            }
            Op::TakeDevice { id } => {
                self.take_device(id).map(|(device, links, console)| Op::PutDevice { device, links, console })
            }
            Op::Move { id, x, y } => {
                let (old_x, old_y) = self.device_position(id)?;
                self.move_device(id, x, y);
                Some(Op::Move { id, x: old_x, y: old_y })
            }
            Op::PutNote { note } => self.put_note(note).map(|id| Op::TakeNote { id }),
            Op::TakeNote { id } => self.take_note(id).map(|note| Op::PutNote { note }),
            Op::NoteText { id, text } => self.set_note_text(id, &text).map(|old| Op::NoteText { id, text: old }),
            Op::NoteFrame { id, frame } => self.set_note_frame(id, frame).map(|old| Op::NoteFrame { id, frame: old }),
            Op::NoteColor { id, color } => self.set_note_color(id, &color).map(|old| Op::NoteColor { id, color: old }),
            Op::Rename { id, name } => self.rename_device(id, &name).map(|old| Op::Rename { id, name: old }),
            Op::Resize { id, size } => self.resize_device(id, size).map(|old| Op::Resize { id, size: old }),
            Op::PutLink { link } => {
                let id = link.id;
                self.put_link(link).then_some(Op::TakeLink { id })
            }
            Op::TakeLink { id } => self.take_link(id).map(|link| Op::PutLink { link }),
            Op::Group(ops) => {
                // Reverse in the opposite order: a deleted device's cables are
                // put back only after every device they plug into exists again.
                let mut reverse: Vec<Op> = ops.into_iter().filter_map(|op| self.run_op(op)).collect();
                reverse.reverse();
                (!reverse.is_empty()).then_some(Op::Group(reverse))
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct UndoHistory {
    undo: Vec<Op>,
    redo: Vec<Op>,
}

impl UndoHistory {
    /// Remembers how to reverse an edit the user just made.
    pub fn record(&mut self, reverse: Op) {
        self.undo.push(reverse);
        if self.undo.len() > UNDO_LIMIT {
            self.undo.remove(0);
        }
        self.redo.clear();
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    /// Reverses the last edit. Entries that no longer apply are skipped.
    pub fn undo(&mut self, topology: &mut Topology) -> bool {
        while let Some(op) = self.undo.pop() {
            if let Some(reverse) = topology.run_op(op) {
                self.redo.push(reverse);
                return true;
            }
        }
        false
    }

    pub fn redo(&mut self, topology: &mut Topology) -> bool {
        while let Some(op) = self.redo.pop() {
            if let Some(reverse) = topology.run_op(op) {
                self.undo.push(reverse);
                return true;
            }
        }
        false
    }
}
