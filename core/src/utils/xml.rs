/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/
use std::str::FromStr;

use num_traits::Num;
use simple_xml::{self, Node};

use crate::error::{Error, Result};

pub fn parse_xml(xml: &str) -> Result<Node> {
    simple_xml::from_string(xml).map_err(|_| Error::ParseError("XML parsing error".into()))
}

pub fn parse_node_path<'a>(root: &'a Node, path: &str) -> Result<&'a Node> {
    let mut node = root;
    for subnode in path.split('/') {
        node = node
            .get_nodes(subnode)
            .and_then(|sub_nodes| sub_nodes.first())
            .ok_or_else(|| Error::ParseError(format!("XML tag `{}` not found", subnode)))?;
    }
    Ok(node)
}

pub fn get_nodes<'a>(root: &'a Node, path: &str) -> Result<&'a Vec<Node>> {
    let (parent, child) = match path.rsplit_once('/') {
        Some((parent_path, child)) => (parse_node_path(root, parent_path)?, child),
        None => (root, path),
    };

    parent
        .get_nodes(child)
        .ok_or_else(|| Error::ParseError(format!("XML tag `{}` not found", path)))
}

pub fn get_tag<T>(xml: &str, path: &str) -> Result<T>
where
    T: FromStr,
{
    let root = parse_xml(xml)?;
    let node = parse_node_path(&root, path)?;

    node.content
        .trim()
        .parse::<T>()
        .map_err(|_| Error::ParseError(format!("Failed to parse XML tag `{}`", path)))
}

pub fn get_tag_usize(xml: &str, path: &str) -> Result<usize> {
    get_tag_hex(xml, path)
}

pub fn get_tag_u64(xml: &str, path: &str) -> Result<u64> {
    get_tag_hex(xml, path)
}

pub fn get_node_hex<N: Num>(node: &Node, path: &str) -> Result<N> {
    let raw_value = &parse_node_path(node, path)?.content;
    let trimmed =
        raw_value.strip_prefix("0x").or_else(|| raw_value.strip_prefix("0X")).unwrap_or(raw_value);
    N::from_str_radix(trimmed, 16)
        .map_err(|_| Error::ParseError(format!("Failed to parse hex XML tag `{}`", path)))
}

pub fn get_tag_hex<N: Num>(xml: &str, path: &str) -> Result<N> {
    let root = parse_xml(xml)?;
    get_node_hex(&root, path)
}
