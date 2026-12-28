//! Test fixtures shared by every module's tests.

use crate::Store;

/// A fresh, empty database. See [`Store::open_temporary`].
pub fn store() -> Store {
    Store::open_temporary().unwrap()
}
