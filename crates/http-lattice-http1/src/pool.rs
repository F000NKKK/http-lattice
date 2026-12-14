//! Bounded exclusive HTTP/1 connections with explicit driver ownership.

use std::{
    io,
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use async_lattice::runtime::{
    race::{Either, race},
    semaphore::Semaphore,
};
use http_lattice_model::{Request, Response};
use http_lattice_platform::{OpenedStream, StreamProvider};

use crate::codec::{self, Input};

pub(super) struct Connection<P: StreamProvider> {
    input: Input<P::Reader>,
    writer: P::Writer,
    driver: Option<Pin<Box<P::Driver>>>,
    born: Instant,
    idle: Instant,
}

impl<P: StreamProvider> Connection<P> {
    pub(super) fn new(stream: OpenedStream<P::Reader, P::Writer, P::Driver>, now: Instant) -> Self {
        Self {
            input: Input::new(stream.reader),
            writer: stream.writer,
            driver: stream.driver.map(Box::pin),
            born: now,
            idle: now,
        }
    }

    pub(super) async fn exchange(
        &mut self,
        head: &[u8],
        request: &Request,
        limit: usize,
    ) -> io::Result<(Response, bool)> {
        let exchange = codec::exchange(&mut self.input, &mut self.writer, head, request, limit);
        if let Some(driver) = &mut self.driver {
            // Borrow the pinned driver, so winning the exchange does not
            // drop it. No task is scheduled while the session is idle.
            match race(exchange, driver.as_mut()).await {
                Either::First(result) => result,
                Either::Second(Err(error)) => Err(error),
                Either::Second(Ok(())) => Err(io::ErrorKind::UnexpectedEof.into()),
            }
        } else {
            exchange.await
        }
    }
}

pub(super) struct Pool<P: StreamProvider> {
    authority: String,
    limit: usize,
    idle_timeout: Duration,
    max_lifetime: Duration,
    pub(super) admission: Arc<Semaphore>,
    idle: Mutex<Vec<Connection<P>>>,
}

impl<P: StreamProvider> Pool<P> {
    pub(super) fn new(
        authority: String,
        limit: NonZeroUsize,
        idle_timeout: Duration,
        max_lifetime: Duration,
    ) -> Self {
        Self {
            authority,
            limit: limit.get(),
            idle_timeout,
            max_lifetime,
            admission: Semaphore::new(limit.get()),
            idle: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn authority(&self) -> &str {
        &self.authority
    }

    fn expired(&self, conn: &Connection<P>, now: Instant) -> bool {
        now.saturating_duration_since(conn.idle) >= self.idle_timeout
            || now.saturating_duration_since(conn.born) >= self.max_lifetime
    }

    pub(super) fn purge(&self, now: Instant) -> usize {
        let expired = {
            let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
            let mut expired = Vec::new();
            let mut index = 0;
            while index < idle.len() {
                if self.expired(&idle[index], now) {
                    expired.push(idle.swap_remove(index));
                } else {
                    index += 1;
                }
            }
            expired
        };
        // Dropping a TLS driver may wake application tasks; never do it
        // while holding the pool lock.
        expired.len()
    }

    pub(super) fn take(&self, now: Instant) -> Option<Connection<P>> {
        self.purge(now);
        self.idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
    }

    pub(super) fn put(&self, mut conn: Connection<P>, now: Instant) {
        conn.idle = now;
        if self.expired(&conn, now) {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < self.limit {
            idle.push(conn);
        } else {
            drop(idle);
            drop(conn);
        }
    }
}
