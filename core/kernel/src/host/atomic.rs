// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/host/atomic.rs

//! Watched atomics: `core`'s, each access of which is a step of the
//! exploration. The kernel's names for them are `crate::sync::atomic`.

use super::explore::{Kind, exchanged, touch};
pub use core::sync::atomic::Ordering;

macro_rules! watched {
    ($name:ident $(<$t:ident>)?, $core:ty, $value:ty, { $($extra:tt)* }) => {
        /// The watched form of `core`'s atomic of the same name.
        #[repr(transparent)]
        pub struct $name $(<$t>)? ($core);

        impl $(<$t>)? $name $(<$t>)?
        {
            pub const fn new(v: $value) -> Self
            {
                Self(<$core>::new(v))
            }

            fn step(&self, kind: Kind)
            {
                touch(core::ptr::from_ref(self) as usize, kind);
            }

            pub fn load(&self, order: Ordering) -> $value
            {
                self.step(Kind::Load);
                self.0.load(order)
            }

            pub fn store(&self, v: $value, order: Ordering)
            {
                self.step(Kind::Store);
                self.0.store(v, order);
            }

            pub fn swap(&self, v: $value, order: Ordering) -> $value
            {
                self.step(Kind::Store);
                self.0.swap(v, order)
            }

            pub fn compare_exchange(
                &self,
                old: $value,
                new: $value,
                success: Ordering,
                failure: Ordering,
            ) -> Result<$value, $value>
            {
                self.step(Kind::Exchange);
                let answer = self.0.compare_exchange(old, new, success, failure);
                exchanged(core::ptr::from_ref(self) as usize, &answer);
                answer
            }

            /// The value, read without a step: for a check of the state
            /// between the CPUs' steps.
            pub fn peek(&self) -> $value
            {
                self.0.load(Ordering::Relaxed)
            }

            $($extra)*
        }
    };
}

macro_rules! arithmetic {
    ($value:ty) => {
        pub fn fetch_add(&self, v: $value, order: Ordering) -> $value
        {
            self.step(Kind::Store);
            self.0.fetch_add(v, order)
        }

        pub fn fetch_sub(&self, v: $value, order: Ordering) -> $value
        {
            self.step(Kind::Store);
            self.0.fetch_sub(v, order)
        }

        pub fn fetch_or(&self, v: $value, order: Ordering) -> $value
        {
            self.step(Kind::Store);
            self.0.fetch_or(v, order)
        }

        pub fn fetch_and(&self, v: $value, order: Ordering) -> $value
        {
            self.step(Kind::Store);
            self.0.fetch_and(v, order)
        }

        pub fn try_update(
            &self,
            success: Ordering,
            failure: Ordering,
            f: impl FnMut($value) -> Option<$value>,
        ) -> Result<$value, $value>
        {
            self.step(Kind::Store);
            self.0.try_update(success, failure, f)
        }
    };
}

watched!(AtomicU8, core::sync::atomic::AtomicU8, u8, {
    arithmetic!(u8);
});
watched!(AtomicU32, core::sync::atomic::AtomicU32, u32, {
    arithmetic!(u32);
});
watched!(AtomicU64, core::sync::atomic::AtomicU64, u64, {
    arithmetic!(u64);
});
watched!(AtomicPtr<T>, core::sync::atomic::AtomicPtr<T>, *mut T, {});
