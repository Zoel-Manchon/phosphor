//! Trabajo en segundo plano.
//!
//! Hashear una carpeta grande lleva segundos (o minutos), y hacerlo en el
//! hilo de la UI congelaba la ventana. Un `Task` es un hilo con un canal de
//! vuelta: la UI lo consulta cada frame sin bloquearse. Igual que el watcher,
//! la concurrencia queda confinada aquí y el core sigue siendo síncrono.

use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::thread;

pub struct Task<T> {
    rx: Receiver<T>,
}

/// Estado de un `Task` al consultarlo.
pub enum Poll<T> {
    Pending,
    Done(T),
    /// El hilo terminó sin dar resultado (entró en pánico).
    Lost,
}

impl<T: Send + 'static> Task<T> {
    /// Lanza `work` en un hilo nuevo. Si el `Task` se descarta antes de que
    /// termine, el resultado simplemente se pierde.
    pub fn spawn(work: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = channel();
        thread::spawn(move || {
            let _ = tx.send(work());
        });
        Self { rx }
    }

    pub fn poll(&self) -> Poll<T> {
        match self.rx.try_recv() {
            Ok(value) => Poll::Done(value),
            Err(TryRecvError::Empty) => Poll::Pending,
            Err(TryRecvError::Disconnected) => Poll::Lost,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn wait<T: Send + 'static>(task: &Task<T>) -> Poll<T> {
        let start = Instant::now();
        loop {
            match task.poll() {
                Poll::Pending if start.elapsed() < Duration::from_secs(5) => thread::sleep(Duration::from_millis(5)),
                other => return other,
            }
        }
    }

    #[test]
    fn delivers_the_result() {
        let task = Task::spawn(|| 6 * 7);
        assert!(matches!(wait(&task), Poll::Done(42)));
    }

    #[test]
    fn a_panicking_worker_is_reported_as_lost() {
        let task: Task<()> = Task::spawn(|| panic!("boom"));
        assert!(matches!(wait(&task), Poll::Lost));
    }
}
