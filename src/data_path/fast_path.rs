//! Stands for the eBPF programs where the crate has none: no value of these types
//! exists.

use std::net::{IpAddr, SocketAddr};

use super::io;
use crate::endpoint::Drained;
use crate::forwarding::limit::Schedule;
use crate::forwarding::{Forwarding, Volume};

pub(super) enum Programs {}

pub(super) enum Counter {}

pub(super) enum Limit {}

pub(super) const FORWARDED: u32 = 0;
pub(super) const DISCARDED: u32 = 0;
pub(super) const WRONG_ADDRESS: u32 = 0;
pub(super) const UNKNOWN_ADDRESS: u32 = 0;
pub(super) const LOST: u32 = 0;
pub(super) const LIMITED: u32 = 0;

impl Programs {
    pub(super) fn counter(&self) -> Option<Counter> {
        match *self {}
    }

    pub(super) fn limit(&self) -> Option<Limit> {
        match *self {}
    }

    pub(super) fn set_hosts(&self, _: &[IpAddr]) -> io::Result<()> {
        match *self {}
    }

    pub(super) fn forward<T>(&self, _: u64, _: &Forwarding, _: &T) {
        match *self {}
    }

    pub(super) fn end(&self, _: u64) {
        match *self {}
    }

    pub(super) fn leave(&self, _: SocketAddr) {
        match *self {}
    }

    pub(super) fn remove_device(&self, _: u32) {
        match *self {}
    }

    pub(super) fn settle(&self, _: Drained) {
        match *self {}
    }

    pub(super) fn count(&self, _: u32) -> u64 {
        match *self {}
    }
}

impl Counter {
    pub(super) fn volume(&self) -> Volume {
        match *self {}
    }
}

impl Limit {
    pub(super) fn schedule(&self) -> &Schedule {
        match *self {}
    }
}
