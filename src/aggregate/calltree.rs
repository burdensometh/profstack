use crate::lifecycle::LifecycleIndex;
use crate::model::Fraction;
use crate::{ErrorKind, ProfError, Result};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallTreeNode {
    pub frame: String,
    pub inclusive_objects: usize,
    pub inclusive_sampled_bytes: u128,
    pub inclusive_estimated_bytes: Fraction,
    pub self_objects: usize,
    pub self_sampled_bytes: u128,
    pub self_estimated_bytes: Fraction,
    pub children: BTreeMap<String, CallTreeNode>,
}

impl CallTreeNode {
    fn root() -> Self { Self::new("<root>".to_owned()) }
    fn new(frame: String) -> Self {
        Self {
            frame,
            inclusive_objects: 0,
            inclusive_sampled_bytes: 0,
            inclusive_estimated_bytes: Fraction::ZERO,
            self_objects: 0,
            self_sampled_bytes: 0,
            self_estimated_bytes: Fraction::ZERO,
            children: BTreeMap::new(),
        }
    }

    fn add_inclusive(&mut self, size: u64, estimated: Fraction) -> Result<()> {
        self.inclusive_objects += 1;
        self.inclusive_sampled_bytes = self.inclusive_sampled_bytes.checked_add(size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "call tree sampled byte overflow"))?;
        self.inclusive_estimated_bytes = self.inclusive_estimated_bytes.checked_add(estimated)?;
        Ok(())
    }

    fn add_self(&mut self, size: u64, estimated: Fraction) -> Result<()> {
        self.self_objects += 1;
        self.self_sampled_bytes = self.self_sampled_bytes.checked_add(size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "call tree self byte overflow"))?;
        self.self_estimated_bytes = self.self_estimated_bytes.checked_add(estimated)?;
        Ok(())
    }

    pub fn find<'a>(&'a self, frames: &[&str]) -> Option<&'a CallTreeNode> {
        let mut node = self;
        for frame in frames { node = node.children.get(*frame)?; }
        Some(node)
    }

    pub fn depth(&self) -> usize {
        1 + self.children.values().map(CallTreeNode::depth).max().unwrap_or(0)
    }

    pub fn node_count(&self) -> usize {
        1 + self.children.values().map(CallTreeNode::node_count).sum::<usize>()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallTree {
    pub cutoff: u64,
    pub root: CallTreeNode,
}

pub fn build_call_tree(index: &LifecycleIndex, cutoff: u64) -> Result<CallTree> {
    let mut root = CallTreeNode::root();
    for lifetime in index.iter().filter(|value| value.is_live_at(cutoff)) {
        let estimated = lifetime.weighted_bytes_at(cutoff)?;
        let remaining = lifetime.remaining_size_at(cutoff);
        root.add_inclusive(remaining, estimated)?;
        let frames: Vec<&str> = if lifetime.stack.is_unknown() {
            vec!["<unknown>"]
        } else {
            lifetime.stack.frames().iter().map(String::as_str).collect()
        };
        let mut node = &mut root;
        for frame in frames {
            node = node.children.entry(frame.to_owned()).or_insert_with(|| CallTreeNode::new(frame.to_owned()));
            node.add_inclusive(remaining, estimated)?;
        }
        node.add_self(remaining, estimated)?;
    }
    Ok(CallTree { cutoff, root })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::{replay, ReplayConfig};

    #[test]
    fn call_tree_has_inclusive_and_self_values() {
        let parsed = parse_str("v2|ALLOC|1|1|1|1|4|1|1|a;b\nv2|ALLOC|1|1|2|2|6|1|1|a;c").unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let replayed = replay(&ordered.events, ReplayConfig::default());
        let tree = build_call_tree(&replayed.index, 3).unwrap();
        assert_eq!(tree.root.inclusive_sampled_bytes, 10);
        assert_eq!(tree.root.find(&["a"]).unwrap().inclusive_objects, 2);
        assert_eq!(tree.root.find(&["a", "b"]).unwrap().self_sampled_bytes, 4);
    }
}
