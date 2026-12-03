//! The MIB browser of PCs and servers: an SNMP v2c manager.
//!
//! The Desktop tab sends one request at a time (Get, GetNext, GetBulk,
//! Walk or Set) to UDP 161 of an agent; the answer comes back as an
//! [`SnmpResult`] for the browser to list. A walk asks with GetBulk until
//! the answers leave the requested subtree.

use super::Pc;
use crate::device::{Action, Timer};
use crate::packet::*;
use crate::snmp::{oid_name, oid_string, parse_oid, resolve_name, PduType, SnmpError, SnmpMessage, SnmpValue, VarBind};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Wait for the agent's answer (packets are slowed down to be watched).
const SNMP_TIMEOUT_MS: u64 = 8000;
const SNMP_TRIES: u8 = 2;
/// Rows a walk collects at most.
const WALK_LIMIT: usize = 300;
const BULK_SIZE: u32 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnmpOp {
    Get,
    GetNext,
    GetBulk,
    Walk,
    Set,
}

/// What the MIB browser asks for.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnmpRequest {
    pub target: Ipv4Addr,
    pub community: String,
    pub op: SnmpOp,
    /// Numeric (`1.3.6.1.2.1.1.5.0`) or named (`sysName.0`).
    pub oid: String,
    /// Set: the new value; a number is sent as INTEGER, anything else as
    /// an OCTET STRING.
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SnmpRow {
    pub oid: String,
    pub name: String,
    pub value: String,
}

/// The browser's answer.
#[derive(Clone, Debug, Serialize)]
pub struct SnmpResult {
    pub target: Ipv4Addr,
    pub op: SnmpOp,
    pub oid: String,
    pub rows: Vec<SnmpRow>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SnmpJob {
    pub request: SnmpRequest,
    pub root: Vec<u32>,
    pub request_id: u32,
    pub src_port: u16,
    pub tries: u8,
    pub rows: Vec<SnmpRow>,
    pub generation: u64,
    /// The last request sent (sent again on timeout).
    pub pending: SnmpMessage,
}

impl Pc {
    pub fn snmp_start(&mut self, request: SnmpRequest) -> Vec<Action> {
        let mut actions = Vec::new();
        self.rt.snmp_generation += 1;
        self.rt.snmp = None;
        let fail = |actions: &mut Vec<Action>, error: String| {
            actions.push(Action::Snmp(SnmpResult {
                target: request.target,
                op: request.op,
                oid: request.oid.clone(),
                rows: Vec::new(),
                error: Some(error),
            }))
        };
        if self.addr().is_none() {
            fail(&mut actions, "이 장치에 IP 주소가 없어요. IP 설정을 먼저 하세요.".into());
            return actions;
        }
        let Some(root) = resolve_name(&request.oid) else {
            fail(&mut actions, format!("OID를 알 수 없어요: {}", request.oid));
            return actions;
        };
        let value = match (&request.op, &request.value) {
            (SnmpOp::Set, Some(v)) => match v.trim().parse::<i64>() {
                Ok(n) => SnmpValue::Integer(n),
                Err(_) => SnmpValue::OctetString(v.clone()),
            },
            (SnmpOp::Set, None) => {
                fail(&mut actions, "Set할 값을 입력하세요.".into());
                return actions;
            }
            _ => SnmpValue::Null,
        };
        let pdu = match request.op {
            SnmpOp::Get => PduType::Get,
            SnmpOp::GetNext => PduType::GetNext,
            SnmpOp::GetBulk | SnmpOp::Walk => PduType::GetBulk,
            SnmpOp::Set => PduType::Set,
        };
        self.rt.snmp_request_id = self.rt.snmp_request_id.wrapping_add(1).max(1);
        let msg = SnmpMessage {
            community: request.community.clone(),
            pdu,
            request_id: self.rt.snmp_request_id,
            error: SnmpError::NoError,
            error_index: 0,
            max_repetitions: if pdu == PduType::GetBulk { BULK_SIZE } else { 0 },
            varbinds: vec![VarBind { oid: oid_string(&root), value }],
        };
        let src_port = self.next_port();
        self.rt.snmp = Some(SnmpJob {
            request,
            root,
            request_id: msg.request_id,
            src_port,
            tries: 0,
            rows: Vec::new(),
            generation: self.rt.snmp_generation,
            pending: msg,
        });
        self.snmp_send(&mut actions);
        actions
    }

    fn snmp_send(&mut self, actions: &mut Vec<Action>) {
        let Some(job) = self.rt.snmp.as_mut() else { return };
        job.tries += 1;
        let (target, src_port, msg, generation) = (job.request.target, job.src_port, job.pending.clone(), job.generation);
        self.send_udp(target, src_port, SNMP_PORT, UdpData::Snmp(msg), actions);
        actions.push(Action::Schedule { delay_ms: SNMP_TIMEOUT_MS, timer: Timer::SnmpStep { generation } });
    }

    pub(super) fn snmp_step(&mut self, generation: u64, actions: &mut Vec<Action>) {
        let Some(job) = &self.rt.snmp else { return };
        if job.generation != generation {
            return;
        }
        if job.tries < SNMP_TRIES {
            return self.snmp_send(actions);
        }
        let error = format!(
            "{}에서 응답이 없어요 (timeout). 커뮤니티 이름, 장치의 snmp-server community 설정, 경로를 확인하세요.",
            job.request.target
        );
        self.snmp_finish(Some(error), actions);
    }

    fn snmp_finish(&mut self, error: Option<String>, actions: &mut Vec<Action>) {
        let Some(job) = self.rt.snmp.take() else { return };
        self.rt.snmp_generation += 1;
        actions.push(Action::Snmp(SnmpResult {
            target: job.request.target,
            op: job.request.op,
            oid: job.request.oid,
            rows: job.rows,
            error,
        }));
    }

    /// An answer from an agent (UDP 161 → our port).
    pub(super) fn snmp_response(&mut self, from: Ipv4Addr, dst_port: u16, msg: &SnmpMessage, actions: &mut Vec<Action>) {
        let Some(job) = self.rt.snmp.as_mut() else { return };
        if from != job.request.target || dst_port != job.src_port || msg.request_id != job.request_id || msg.pdu != PduType::Response {
            return;
        }
        if msg.error != SnmpError::NoError {
            let hint = match msg.error {
                SnmpError::NoAccess => " (읽기 전용(RO) 커뮤니티이거나 쓸 수 없는 객체)",
                SnmpError::NotWritable => " (이 객체는 읽기 전용이에요)",
                SnmpError::WrongType => " (값의 형식이 맞지 않아요)",
                SnmpError::WrongValue => " (허용되지 않는 값이에요)",
                _ => "",
            };
            let error = format!("Error: {}{hint}", msg.error.label());
            return self.snmp_finish(Some(error), actions);
        }
        let walk = job.request.op == SnmpOp::Walk;
        let mut last = None;
        let mut left_subtree = false;
        for vb in &msg.varbinds {
            let oid = parse_oid(&vb.oid).unwrap_or_default();
            if walk && (!oid.starts_with(&job.root) || vb.value == SnmpValue::EndOfMibView) {
                left_subtree = true;
                break;
            }
            job.rows.push(SnmpRow { oid: vb.oid.clone(), name: oid_name(&oid), value: vb.value.display() });
            last = Some(oid);
        }
        let more = walk && !left_subtree && job.rows.len() < WALK_LIMIT;
        match (more, last) {
            (true, Some(last)) => {
                self.rt.snmp_request_id = self.rt.snmp_request_id.wrapping_add(1).max(1);
                let id = self.rt.snmp_request_id;
                let Some(job) = self.rt.snmp.as_mut() else { return };
                job.request_id = id;
                job.tries = 0;
                job.pending.request_id = id;
                job.pending.varbinds = vec![VarBind { oid: oid_string(&last), value: SnmpValue::Null }];
                self.rt.snmp_generation += 1;
                job.generation = self.rt.snmp_generation;
                self.snmp_send(actions);
            }
            _ => self.snmp_finish(None, actions),
        }
    }
}
