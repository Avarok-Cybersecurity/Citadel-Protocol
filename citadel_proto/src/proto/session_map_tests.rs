//! The session map's lookups, by device and by account.

use super::*;

const A: DeviceId = [1; 16];
const B: DeviceId = [2; 16];

#[test]
fn two_devices_of_one_account_are_held_side_by_side() {
    let mut map = SessionMap::default();
    assert!(map.insert(SessionKey::new(7, A), "a").is_none());
    assert!(map.insert(SessionKey::new(7, B), "b").is_none());
    assert_eq!(map.get(&SessionKey::new(7, A)), Some(&"a"));
    assert_eq!(map.get(&SessionKey::new(7, B)), Some(&"b"));
    assert_eq!(map.of_cid(7).count(), 2);
}

#[test]
fn the_same_device_replaces_its_own_entry_only() {
    let mut map = SessionMap::default();
    let _ = map.insert(SessionKey::new(7, A), "a1");
    let _ = map.insert(SessionKey::new(7, B), "b");
    assert_eq!(map.insert(SessionKey::new(7, A), "a2"), Some("a1"));
    assert_eq!(map.get(&SessionKey::new(7, B)), Some(&"b"));
}

#[test]
fn removing_one_device_leaves_the_other() {
    let mut map = SessionMap::default();
    let _ = map.insert(SessionKey::new(7, A), "a");
    let _ = map.insert(SessionKey::new(7, B), "b");
    assert_eq!(map.remove(&SessionKey::new(7, A)), Some("a"));
    assert!(map.contains_cid(7));
    assert_eq!(map.remove(&SessionKey::new(7, B)), Some("b"));
    assert!(!map.contains_cid(7));
    assert_eq!(map.remove(&SessionKey::new(7, B)), None);
}

#[test]
fn sole_answers_only_for_a_single_device() {
    let mut map = SessionMap::default();
    assert_eq!(map.sole(7), None);
    let _ = map.insert(SessionKey::new(7, A), "a");
    assert_eq!(map.sole(7), Some(&"a"));
    let _ = map.insert(SessionKey::new(7, B), "b");
    assert_eq!(map.sole(7), None);
}

#[test]
fn a_device_target_covers_only_that_device() {
    let target = AdmissionTarget::Device(SessionKey::new(7, A));
    assert!(target.covers(Some(7), Some(A)));
    assert!(!target.covers(Some(7), Some(B)));
    assert!(!target.covers(Some(7), None));
    assert!(AdmissionTarget::Account(7).covers(Some(7), None));
    let mut held = HashMap::new();
    let _ = held.insert(SessionKey::new(7, B), ());
    assert!(!target.reserved(&held));
    assert!(AdmissionTarget::Account(7).reserved(&held));
}

#[test]
fn a_target_names_one_device_or_every_device() {
    let mut map = SessionMap::default();
    let _ = map.insert(SessionKey::new(7, A), "a");
    let _ = map.insert(SessionKey::new(7, B), "b");
    let one = map.targets(DeviceTarget::One(SessionKey::new(7, B)));
    assert_eq!(one, vec![(SessionKey::new(7, B), &"b")]);
    assert_eq!(map.targets(DeviceTarget::AllOf(7)).len(), 2);
    assert!(map
        .targets(DeviceTarget::One(SessionKey::new(8, A)))
        .is_empty());
}

#[test]
fn iteration_covers_every_device_of_every_account() {
    let mut map = SessionMap::default();
    let _ = map.insert(SessionKey::new(7, A), 1);
    let _ = map.insert(SessionKey::new(7, B), 2);
    let _ = map.insert(SessionKey::new(9, A), 3);
    let mut seen: Vec<_> = map.iter().map(|(key, v)| (key, *v)).collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            (SessionKey::new(7, A), 1),
            (SessionKey::new(7, B), 2),
            (SessionKey::new(9, A), 3)
        ]
    );
    assert_eq!(map.values().sum::<i32>(), 6);
}

#[test]
fn the_newest_is_the_device_last_signed_in() {
    let mut map = SessionMap::default();
    let _ = map.insert(SessionKey::new(7, A), "a1");
    let _ = map.insert(SessionKey::new(7, B), "b");
    let newest = |map: &SessionMap<&str>| map.targets(DeviceTarget::Newest(7))[0].0;
    assert_eq!(newest(&map), SessionKey::new(7, B));
    let _ = map.insert(SessionKey::new(7, A), "a2");
    assert_eq!(newest(&map), SessionKey::new(7, A));
    let _ = map.remove(&SessionKey::new(7, A));
    assert_eq!(newest(&map), SessionKey::new(7, B));
}
