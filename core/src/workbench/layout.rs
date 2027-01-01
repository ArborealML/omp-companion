use super::*;
use std::collections::HashMap;

impl Layout {
    pub fn apply(&mut self, change: &Change) -> bool {
        match change {
            Change::Open { id } => append_missing(&mut self.tabs, id),
            Change::Close { id } => {
                if !remove(&mut self.tabs, id) {
                    return false;
                }
                for group in &mut self.groups {
                    remove(&mut group.tabs, id);
                }
                true
            }
            Change::Move { id, before } => place(&mut self.tabs, id, before.as_deref(), false),
            Change::Project { path, before } => {
                place(&mut self.projects, path, before.as_deref(), true)
            }
            Change::Pin {
                id,
                project,
                pinned,
            } => {
                let pins = if *project {
                    &mut self.pinned
                } else {
                    &mut self.pinned_sessions
                };
                if *pinned {
                    append_missing(pins, id)
                } else {
                    remove(pins, id)
                }
            }
            Change::Group { group } => self.create_group(group),
            Change::RenameGroup { id, name } => {
                let Some(group) = self.groups.iter_mut().find(|group| group.id == *id) else {
                    return false;
                };
                if group.name == *name {
                    return false;
                }
                group.name.clone_from(name);
                true
            }
            Change::Assign { id, group, project } => {
                self.assign(id, group.as_deref(), project)
            }
            Change::Ungroup { id } => {
                let Some(index) = self.groups.iter().position(|group| group.id == *id) else {
                    return false;
                };
                self.groups.remove(index);
                true
            }
        }
    }

    fn create_group(&mut self, group: &Group) -> bool {
        if self.groups.iter().any(|old| old.id == group.id)
            || group
                .tabs
                .iter()
                .enumerate()
                .any(|(index, id)| !self.tabs.contains(id) || group.tabs[..index].contains(id))
        {
            return false;
        }
        for old in &mut self.groups {
            old.tabs.retain(|id| !group.tabs.contains(id));
        }
        self.groups.push(group.clone());
        true
    }

    fn assign(&mut self, id: &str, group: Option<&str>, project: &str) -> bool {
        let Some(group) = group else {
            return self
                .groups
                .iter_mut()
                .filter(|entry| entry.project == project)
                .any(|entry| remove(&mut entry.tabs, id));
        };
        // Check the destination before taking the tab from its current group.
        let Some(index) = self
            .groups
            .iter()
            .position(|entry| entry.id == group && entry.project == project)
        else {
            return false;
        };
        if self.groups[index].tabs.iter().any(|tab| tab == id)
            || !self.tabs.iter().any(|tab| tab == id)
        {
            return false;
        }
        let member = self
            .groups
            .iter_mut()
            .find_map(|entry| {
                let index = entry.tabs.iter().position(|tab| tab == id)?;
                Some(entry.tabs.remove(index))
            })
            .unwrap_or_else(|| id.to_owned());
        self.groups[index].tabs.push(member);
        true
    }

    pub fn merge(&mut self, source: &Self) {
        for (current, incoming) in [
            (&mut self.tabs, &source.tabs),
            (&mut self.projects, &source.projects),
            (&mut self.pinned, &source.pinned),
            (&mut self.pinned_sessions, &source.pinned_sessions),
        ] {
            for id in incoming {
                append_missing(current, id);
            }
        }
        for group in &source.groups {
            let index = self
                .groups
                .iter()
                .position(|old| old.id == group.id)
                .unwrap_or_else(|| {
                    let index = self.groups.len();
                    self.groups.push(Group {
                        id: group.id.clone(),
                        project: group.project.clone(),
                        name: group.name.clone(),
                        tabs: Vec::new(),
                    });
                    index
                });
            // The destination's project and existing tab assignments win conflicts.
            if self.groups[index].project == group.project {
                for id in &group.tabs {
                    if self.tabs.contains(id)
                        && !self.groups.iter().any(|old| old.tabs.contains(id))
                    {
                        self.groups[index].tabs.push(id.clone());
                    }
                }
            }
        }
    }

    pub fn changes(&self, next: &Self) -> Vec<Change> {
        let mut changes = Vec::new();
        order_changes(&self.tabs, &next.tabs, false, &mut changes);
        order_changes(&self.projects, &next.projects, true, &mut changes);
        pin_changes(&self.pinned, &next.pinned, true, &mut changes);
        pin_changes(
            &self.pinned_sessions,
            &next.pinned_sessions,
            false,
            &mut changes,
        );

        self.group_changes(next, &mut changes);
        changes
    }

    fn group_changes(&self, next: &Self, changes: &mut Vec<Change>) {
        if self.groups == next.groups {
            return;
        }
        let mut groups: HashMap<_, _> = next
            .groups
            .iter()
            .map(|group| (group.id.as_str(), (group, None)))
            .collect();
        let mut previous_membership = HashMap::new();
        for old in &self.groups {
            let Some((group, previous)) = groups.get_mut(old.id.as_str()) else {
                // Deleting the group unassigns only the members it still has.
                changes.push(Change::Ungroup { id: old.id.clone() });
                continue;
            };
            *previous = Some(old);
            if old.tabs != group.tabs {
                previous_membership.extend(old.tabs.iter().map(|id| (id.as_str(), old)));
            }
        }
        for group in &next.groups {
            if let Some(old) = groups[group.id.as_str()].1 {
                if old.name != group.name {
                    changes.push(Change::RenameGroup {
                        id: group.id.clone(),
                        name: group.name.clone(),
                    });
                }
                if old.tabs == group.tabs {
                    continue;
                }
                for id in &group.tabs {
                    let previous = previous_membership.remove(id.as_str());
                    if previous.is_none_or(|previous| previous.id != group.id) {
                        changes.push(Change::Assign {
                            id: id.clone(),
                            group: Some(group.id.clone()),
                            project: old.project.clone(),
                        });
                    }
                }
            } else {
                changes.push(Change::Group {
                    group: group.clone(),
                });
                for id in &group.tabs {
                    previous_membership.remove(id.as_str());
                }
            }
        }
        // Closes remove membership already, so only unassign tabs that stayed open.
        if !previous_membership.is_empty() {
            for id in &next.tabs {
                if let Some(old) = previous_membership.get(id.as_str()) {
                    changes.push(Change::Assign {
                        id: id.clone(),
                        group: None,
                        project: old.project.clone(),
                    });
                }
            }
        }
    }
}

fn append_missing(ids: &mut Vec<String>, id: &str) -> bool {
    if ids.iter().any(|old| old == id) {
        return false;
    }
    ids.push(id.to_owned());
    true
}

fn remove(ids: &mut Vec<String>, id: &str) -> bool {
    let Some(index) = ids.iter().position(|old| old == id) else {
        return false;
    };
    ids.remove(index);
    true
}

fn place(ids: &mut Vec<String>, id: &str, before: Option<&str>, insert: bool) -> bool {
    let from = ids.iter().position(|old| old == id);
    if from.is_none() && !insert {
        return false;
    }
    // A concurrent close can remove the anchor. In that case, place at the end.
    let to = before
        .and_then(|before| ids.iter().position(|old| old == before))
        .unwrap_or(ids.len());
    match from {
        Some(from) if from > to => ids[to..=from].rotate_right(1),
        Some(from) if from + 1 < to => ids[from..to].rotate_left(1),
        Some(_) => return false,
        None => ids.insert(to, id.to_owned()),
    }
    true
}

fn order_changes(current: &[String], next: &[String], project: bool, changes: &mut Vec<Change>) {
    if current == next {
        return;
    }
    let positions: HashMap<_, _> = next
        .iter()
        .enumerate()
        .map(|(index, id)| (id.as_str(), index))
        .collect();
    // Leave a longest increasing subsequence of desired positions in place. Each
    // remaining item needs exactly one move or insertion. An absent link marks
    // an item missing from the current order; a present link stores its predecessor.
    let mut links = vec![None; next.len()];
    let mut tails = Vec::new();
    for id in current {
        if let Some(&index) = positions.get(id.as_str()) {
            extend_order(index, &mut tails, &mut links);
        } else if !project {
            changes.push(Change::Close { id: id.clone() });
        }
    }
    if !project {
        // Opens append. Use the desired order for the new suffix to minimize moves.
        for (index, id) in next.iter().enumerate() {
            if links[index].is_none() {
                changes.push(Change::Open { id: id.clone() });
                extend_order(index, &mut tails, &mut links);
            }
        }
    }
    let mut keep = tails.last().copied();
    for (index, id) in next.iter().enumerate().rev() {
        if keep == Some(index) {
            keep = links[index].unwrap();
            continue;
        }
        let before = next.get(index + 1).cloned();
        changes.push(if project {
            Change::Project {
                path: id.clone(),
                before,
            }
        } else {
            Change::Move {
                id: id.clone(),
                before,
            }
        });
    }
}

fn extend_order(index: usize, tails: &mut Vec<usize>, links: &mut [Option<Option<usize>>]) {
    let slot = tails.partition_point(|&tail| tail < index);
    links[index] = Some(slot.checked_sub(1).map(|previous| tails[previous]));
    if slot == tails.len() {
        tails.push(index);
    } else {
        tails[slot] = index;
    }
}

fn pin_changes(current: &[String], next: &[String], project: bool, changes: &mut Vec<Change>) {
    if current == next {
        return;
    }
    for (from, to, pinned) in [(current, next, false), (next, current, true)] {
        for id in from.iter().filter(|id| !to.contains(id)) {
            changes.push(Change::Pin {
                id: id.clone(),
                project,
                pinned,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids<const N: usize>(values: [&str; N]) -> Vec<String> {
        values.into_iter().map(str::to_owned).collect()
    }

    fn group<const N: usize>(id: &str, tabs: [&str; N]) -> Group {
        Group {
            id: id.into(),
            project: "project".into(),
            name: id.into(),
            tabs: ids(tabs),
        }
    }

    #[test]
    fn disjoint_changes_survive_in_either_order() {
        let base = Layout {
            tabs: ids(["one", "two", "three"]),
            projects: ids(["project"]),
            groups: vec![group("group", ["one"])],
            ..Layout::default()
        };
        let left = Layout {
            tabs: ids(["new", "one", "two", "three"]),
            pinned: ids(["project"]),
            ..base.clone()
        };
        let right = Layout {
            tabs: ids(["one", "two"]),
            pinned_sessions: ids(["two"]),
            groups: vec![group("group", ["one", "two"])],
            ..base.clone()
        };
        let left = base.changes(&left);
        let right = base.changes(&right);
        let expected = Layout {
            tabs: ids(["new", "one", "two"]),
            projects: ids(["project"]),
            pinned: ids(["project"]),
            pinned_sessions: ids(["two"]),
            groups: vec![group("group", ["one", "two"])],
        };
        for (first, second) in [(&left, &right), (&right, &left)] {
            let mut layout = base.clone();
            for change in first.iter().chain(second) {
                assert!(layout.apply(change));
            }
            assert_eq!(layout, expected);
        }
    }

    #[test]
    fn concurrent_group_rename_and_tab_move_survive_in_either_order() {
        let base = Layout {
            tabs: ids(["one", "two"]),
            groups: vec![group("first", ["one", "two"]), group("second", [])],
            ..Layout::default()
        };
        let mut renamed = base.clone();
        renamed.groups[0].name = "Renamed".into();
        let mut moved = base.clone();
        moved.groups[0].tabs = ids(["one"]);
        moved.groups[1].tabs = ids(["two"]);
        let rename = base.changes(&renamed);
        let move_tab = base.changes(&moved);
        moved.groups[0].name = "Renamed".into();

        for (first, second) in [(&rename, &move_tab), (&move_tab, &rename)] {
            let mut layout = base.clone();
            for change in first.iter().chain(second) {
                layout.apply(change);
            }
            assert_eq!(layout, moved);
        }
    }

    #[test]
    fn concurrent_assignments_to_the_same_group_keep_both_tabs() {
        let base = Layout {
            tabs: ids(["one", "two"]),
            groups: vec![group("group", [])],
            ..Layout::default()
        };
        let mut left = base.clone();
        left.groups[0].tabs = ids(["one"]);
        let mut right = base.clone();
        right.groups[0].tabs = ids(["two"]);
        let left = base.changes(&left);
        let right = base.changes(&right);

        for (first, second) in [(&left, &right), (&right, &left)] {
            let mut layout = base.clone();
            for change in first.iter().chain(second) {
                layout.apply(change);
            }
            layout.groups[0].tabs.sort_unstable();
            assert_eq!(layout.groups[0].tabs, ids(["one", "two"]));
        }
    }

    #[test]
    fn stale_group_edits_do_not_recreate_a_deleted_group_or_detach_its_intended_tab() {
        let base = Layout {
            tabs: ids(["one", "two"]),
            groups: vec![group("first", ["one"]), group("second", ["two"])],
            ..Layout::default()
        };
        let mut edited = base.clone();
        edited.groups[0].name = "Renamed".into();
        edited.groups[0].tabs.push("two".into());
        edited.groups[1].tabs.clear();
        let changes = base.changes(&edited);

        let mut deleted = base;
        assert!(deleted.apply(&Change::Ungroup { id: "first".into() }));
        let mut rebased = deleted.clone();
        for change in &changes {
            assert!(!rebased.apply(change));
        }
        assert_eq!(rebased, deleted);
    }

    #[test]
    fn membership_order_is_not_a_group_edit() {
        let base = Layout {
            tabs: ids(["one", "two"]),
            groups: vec![group("group", ["one", "two"])],
            ..Layout::default()
        };
        let mut next = base.clone();
        next.groups[0].tabs.reverse();

        assert!(base.changes(&next).is_empty());
    }

    #[test]
    fn closing_last_tab_keeps_project_order_and_removes_group_membership() {
        let mut layout = Layout {
            tabs: ids(["only"]),
            projects: ids(["project", "inactive"]),
            pinned_sessions: ids(["only"]),
            groups: vec![group("group", ["only"])],
            ..Layout::default()
        };
        let next = Layout {
            tabs: vec![],
            projects: vec![],
            groups: vec![group("group", [])],
            ..layout.clone()
        };
        let close = Change::Close { id: "only".into() };
        assert_eq!(layout.changes(&next), [close.clone()]);
        assert!(layout.apply(&close));
        assert!(!layout.apply(&close));
        assert_eq!(
            layout,
            Layout {
                projects: ids(["project", "inactive"]),
                ..next
            }
        );
    }

    #[test]
    fn moving_a_tab_into_a_group_only_updates_the_destination() {
        let mut layout = Layout {
            tabs: ids(["one", "two", "three"]),
            groups: vec![group("first", ["one", "two"]), group("second", ["three"])],
            ..Layout::default()
        };
        let next = Layout {
            groups: vec![group("first", ["one"]), group("second", ["three", "two"])],
            ..layout.clone()
        };
        let changes = layout.changes(&next);
        assert_eq!(
            changes,
            [Change::Assign {
                id: "two".into(),
                group: Some("second".into()),
                project: "project".into(),
            }]
        );
        assert!(layout.apply(&changes[0]));
        assert!(!layout.apply(&changes[0]));
        for (id, group, project) in [
            ("one", Some("second"), "other"),
            ("one", None, "other"),
            ("closed", Some("second"), "project"),
        ] {
            assert!(!layout.apply(&Change::Assign {
                id: id.into(),
                group: group.map(String::from),
                project: project.into(),
            }));
        }
        assert_eq!(layout, next);

        let mut removed = next;
        removed.groups[0].tabs.clear();
        let changes = layout.changes(&removed);
        assert_eq!(
            changes,
            [Change::Assign {
                id: "one".into(),
                group: None,
                project: "project".into(),
            }]
        );
        assert!(layout.apply(&changes[0]));
        assert!(!layout.apply(&changes[0]));
        assert_eq!(layout, removed);
    }

    #[test]
    fn creating_a_group_takes_its_initial_members_and_cannot_overwrite_a_group() {
        let mut layout = Layout {
            tabs: ids(["one", "two", "three"]),
            groups: vec![group("first", ["one", "three"])],
            ..Layout::default()
        };
        let created = group("second", ["one", "two"]);
        let next = Layout {
            groups: vec![group("first", ["three"]), created.clone()],
            ..layout.clone()
        };
        let changes = layout.changes(&next);
        assert_eq!(changes, [Change::Group { group: created }]);

        assert!(layout.apply(&changes[0]));
        assert!(!layout.apply(&changes[0]));
        for invalid in [
            group("second", ["three"]),
            group("new", ["three", "closed"]),
            group("new", ["three", "three"]),
        ] {
            assert!(!layout.apply(&Change::Group { group: invalid }));
        }
        assert_eq!(layout, next);
    }

    #[test]
    fn rotating_order_moves_only_one_existing_item_per_list() {
        let mut layout = Layout {
            tabs: ids(["a", "b", "c", "d"]),
            projects: ids(["first", "second", "third"]),
            ..Layout::default()
        };
        let next = Layout {
            tabs: ids(["b", "c", "d", "a"]),
            projects: ids(["second", "new", "third", "first"]),
            ..Layout::default()
        };
        let changes = layout.changes(&next);
        assert_eq!(
            changes,
            [
                Change::Move {
                    id: "a".into(),
                    before: None,
                },
                Change::Project {
                    path: "first".into(),
                    before: None,
                },
                Change::Project {
                    path: "new".into(),
                    before: Some("third".into()),
                },
            ]
        );
        for change in &changes {
            assert!(layout.apply(change));
        }
        assert_eq!(layout, next);
        for (id, before) in [("b", Some("b")), ("b", Some("c")), ("a", None)] {
            assert!(!layout.apply(&Change::Move {
                id: id.into(),
                before: before.map(String::from),
            }));
        }
    }

    #[test]
    fn a_move_after_a_concurrent_close_does_not_reopen_tabs() {
        let mut layout = Layout {
            tabs: ids(["first", "last"]),
            ..Layout::default()
        };
        assert!(layout.apply(&Change::Move {
            id: "first".into(),
            before: Some("closed".into()),
        }));
        assert!(!layout.apply(&Change::Move {
            id: "closed".into(),
            before: Some("last".into()),
        }));
        assert_eq!(layout.tabs, ids(["last", "first"]));
    }

    #[test]
    fn merge_appends_without_overwriting_group_metadata_or_stealing_tabs() {
        let mut layout = Layout {
            tabs: ids(["one", "two"]),
            projects: ids(["project", "local"]),
            pinned: ids(["local"]),
            pinned_sessions: ids(["one"]),
            groups: vec![group("shared", ["one"]), group("local", ["two"])],
        };
        let mut source = Layout {
            tabs: ids(["three", "two", "one", "four"]),
            projects: ids(["remote", "project"]),
            pinned: ids(["remote", "local"]),
            pinned_sessions: ids(["three", "one"]),
            groups: vec![
                group("shared", ["two", "three"]),
                group("remote", ["one", "four"]),
            ],
        };
        source.groups[0].name = "Different name".into();
        layout.merge(&source);
        assert_eq!(
            layout,
            Layout {
                tabs: ids(["one", "two", "three", "four"]),
                projects: ids(["project", "local", "remote"]),
                pinned: ids(["local", "remote"]),
                pinned_sessions: ids(["one", "three"]),
                groups: vec![
                    group("shared", ["one", "three"]),
                    group("local", ["two"]),
                    group("remote", ["four"]),
                ],
            }
        );
    }
}
