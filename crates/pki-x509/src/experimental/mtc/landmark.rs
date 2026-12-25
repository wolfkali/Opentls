//! Landmarks (`draft-ietf-plants-merkle-tree-certs-09` §6.4.1 to §6.4.4).
//!
//! A landmark sequence is append-only and numbered from zero; landmark zero
//! has tree size 0 and expiry 0; tree sizes strictly increase, expiries
//! never decrease. Landmark `L > 0` has two landmark subtrees, the subtrees
//! covering `[size(L-1), size(L))` (§4.5); landmark 0 has `[0, 0)` twice.
//! A landmark is active until its expiry time (seconds since the Epoch);
//! landmark 0 is never active.

use super::MtcError;
use super::tree::covering_subtrees;

/// Largest landmark sequence held (anti-DoS bound on a sequence received
/// from outside: a CA allocating one landmark per hour for a century stays
/// below it).
pub const MAX_LANDMARKS: usize = 1 << 20;

/// One landmark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Landmark {
    /// Landmark number.
    pub number: u64,
    /// Tree size when allocated.
    pub tree_size: u64,
    /// Expiry, seconds since the Epoch.
    pub expiry: u64,
}

/// A validated landmark sequence of one issuance log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandmarkSequence {
    /// Landmarks, `landmarks[i].number == i`.
    landmarks: Vec<Landmark>,
}

impl Default for LandmarkSequence {
    fn default() -> Self {
        Self::new()
    }
}

impl LandmarkSequence {
    /// Sequence holding only landmark 0.
    #[must_use]
    pub fn new() -> Self {
        Self {
            landmarks: vec![Landmark {
                number: 0,
                tree_size: 0,
                expiry: 0,
            }],
        }
    }

    /// Validates a published sequence (§6.4.1 rules).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`].
    pub fn from_landmarks(landmarks: Vec<Landmark>) -> Result<Self, MtcError> {
        if landmarks.len() > MAX_LANDMARKS {
            return Err(MtcError::InvalidLandmark);
        }
        let mut prev: Option<&Landmark> = None;
        for (i, l) in landmarks.iter().enumerate() {
            if u64::try_from(i).ok() != Some(l.number) {
                return Err(MtcError::InvalidLandmark);
            }
            let ok = match prev {
                None => l.tree_size == 0 && l.expiry == 0,
                Some(p) => l.tree_size > p.tree_size && l.expiry >= p.expiry,
            };
            if !ok {
                return Err(MtcError::InvalidLandmark);
            }
            prev = Some(l);
        }
        if landmarks.is_empty() {
            return Err(MtcError::InvalidLandmark);
        }
        Ok(Self { landmarks })
    }

    /// Landmarks, in order.
    #[must_use]
    pub fn landmarks(&self) -> &[Landmark] {
        &self.landmarks
    }

    /// Latest landmark.
    #[must_use]
    pub fn latest(&self) -> Option<&Landmark> {
        self.landmarks.last()
    }

    /// Appends a landmark of `tree_size` expiring at `expiry`, returns its
    /// number.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`] (tree size not above the previous one,
    /// expiry before the previous one, sequence full).
    pub fn push(&mut self, tree_size: u64, expiry: u64) -> Result<u64, MtcError> {
        let prev = self.landmarks.last().ok_or(MtcError::InvalidLandmark)?;
        if tree_size <= prev.tree_size
            || expiry < prev.expiry
            || self.landmarks.len() >= MAX_LANDMARKS
        {
            return Err(MtcError::InvalidLandmark);
        }
        let number = prev.number + 1;
        self.landmarks.push(Landmark {
            number,
            tree_size,
            expiry,
        });
        Ok(number)
    }

    /// Landmark `number`.
    fn get(&self, number: u64) -> Result<&Landmark, MtcError> {
        usize::try_from(number)
            .ok()
            .and_then(|i| self.landmarks.get(i))
            .ok_or(MtcError::InvalidLandmark)
    }

    /// The two landmark subtrees of landmark `number` (§6.4.1).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`] (unknown landmark).
    pub fn subtrees(&self, number: u64) -> Result<[(u64, u64); 2], MtcError> {
        if number == 0 {
            self.get(0)?;
            return Ok([(0, 0), (0, 0)]);
        }
        let cur = self.get(number)?;
        let prev = self.get(number - 1)?;
        covering_subtrees(prev.tree_size, cur.tree_size)
    }

    /// For entry `index`, the lowest landmark whose tree size is above
    /// `index` and the landmark subtree containing it (§6.4.4 steps 2 and
    /// 3).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`] if no landmark covers the entry yet.
    pub fn landmark_for_index(&self, index: u64) -> Result<(u64, (u64, u64)), MtcError> {
        let pos = self.landmarks.partition_point(|l| l.tree_size <= index);
        let l = self.landmarks.get(pos).ok_or(MtcError::InvalidLandmark)?;
        self.subtrees(l.number)?
            .into_iter()
            .find(|&(s, e)| s <= index && index < e)
            .map(|st| (l.number, st))
            .ok_or(MtcError::InvalidLandmark)
    }

    /// Numbers of the landmarks active at `now` (expiry not reached).
    pub fn active(&self, now: u64) -> impl Iterator<Item = u64> + '_ {
        self.landmarks
            .iter()
            .filter(move |l| l.number != 0 && l.expiry > now)
            .map(|l| l.number)
    }
}
