//! 3-valued monotonic over-approximating server-search algebra (`All | Nothing | Some(F)`),
//! NNF negation pushdown, contradiction detection, and re-exports of target compilers
//! (IMAP, JMAP, Gmail, Microsoft Graph) and the local exact post-filter evaluator.

use core_model::SearchExpr;
use serde::{Deserialize, Serialize};

use crate::search::local_eval::parse_bool_str;
use crate::search::parser::{MAX_DEPTH, RichFilterField, RichSearchExpr};

pub use crate::search::local_eval::{
    LocalEvalContext, eval_ast_locally, eval_ast_locally_with_context, eval_rich_locally,
    eval_rich_structured_only,
};
pub use crate::search::server_compilers::{
    GraphQueryPlan, compile_gmail_query, compile_gmail_query_rich, compile_graph_query,
    compile_graph_query_rich, compile_imap_search, compile_imap_search_rich, compile_jmap_filter,
    compile_jmap_filter_rich,
};

/// 3-valued sound over-approximating remote server search plan.
///
/// Soundness invariant: for every query `Q` and every message `m`,
/// `eval_locally(Q, m) == true` implies `m` is included in the candidate set of `plan(Q)`.
/// Zero false negatives are guaranteed even under arbitrary `AND`/`OR`/`NOT` nesting
/// with backend-unsupported predicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "filter", rename_all = "snake_case")]
pub enum ServerQueryPlan<F> {
    /// Matches all messages (tautology or sound over-approximation when remote cannot filter).
    All,
    /// Matches zero messages (provable contradiction — remote round-trip can be skipped).
    Nothing,
    /// Remote filter guaranteed to return a superset of all true matches.
    Some(F),
}

/// Compiled server search plan paired with an exactness witness.
///
/// Distinguishes an exact tautology (`All, exact = true`, whose negation is `Nothing`)
/// from an over-approximated `Unknown` predicate (`All, exact = false`, whose negation
/// MUST remain `All` to preserve monotonicity and zero false negatives).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledServerPlan<F> {
    pub plan: ServerQueryPlan<F>,
    pub exact: bool,
    pub requires_local_post_filter: bool,
}

impl<F> CompiledServerPlan<F> {
    /// Exact tautology (`True`): `NOT(All_exact) == Nothing`.
    #[must_use]
    pub const fn all_exact() -> Self {
        Self {
            plan: ServerQueryPlan::All,
            exact: true,
            requires_local_post_filter: false,
        }
    }

    /// Sound over-approximation for an unsupported (`Unknown`) predicate:
    /// `NOT(Unknown) == Unknown (All)` so local post-filtering evaluates `NOT x` accurately.
    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            plan: ServerQueryPlan::All,
            exact: false,
            requires_local_post_filter: true,
        }
    }

    /// Provable contradiction (`False`): `AND(Nothing, _) == Nothing`, `NOT(Nothing) == All`.
    #[must_use]
    pub const fn nothing() -> Self {
        Self {
            plan: ServerQueryPlan::Nothing,
            exact: true,
            requires_local_post_filter: false,
        }
    }

    /// Exact backend filter representing the predicate with zero loss of precision.
    #[must_use]
    pub const fn exact_filter(filter: F) -> Self {
        Self {
            plan: ServerQueryPlan::Some(filter),
            exact: true,
            requires_local_post_filter: false,
        }
    }

    /// Sound superset backend filter requiring local exact post-filtering.
    #[must_use]
    pub const fn approx_filter(filter: F) -> Self {
        Self {
            plan: ServerQueryPlan::Some(filter),
            exact: false,
            requires_local_post_filter: true,
        }
    }

    /// Conjunction in the 3-valued algebra:
    /// - `AND(Nothing, _) = Nothing`
    /// - `AND(All, x) = x` (preserving inexactness if `All` came from `Unknown`)
    /// - `AND(Some(a), Some(b)) = combine(a, b)`
    #[must_use]
    pub fn and_with<C>(self, other: Self, combine: C) -> Self
    where
        C: FnOnce(F, F) -> (ServerQueryPlan<F>, bool),
    {
        match (self.plan, other.plan) {
            (ServerQueryPlan::Nothing, _) | (_, ServerQueryPlan::Nothing) => Self::nothing(),
            (ServerQueryPlan::All, rhs) => {
                let exact = self.exact && other.exact;
                Self {
                    plan: rhs,
                    exact,
                    requires_local_post_filter: !exact
                        || self.requires_local_post_filter
                        || other.requires_local_post_filter,
                }
            }
            (lhs, ServerQueryPlan::All) => {
                let exact = self.exact && other.exact;
                Self {
                    plan: lhs,
                    exact,
                    requires_local_post_filter: !exact
                        || self.requires_local_post_filter
                        || other.requires_local_post_filter,
                }
            }
            (ServerQueryPlan::Some(a), ServerQueryPlan::Some(b)) => {
                let (plan, combine_exact) = combine(a, b);
                let exact = self.exact && other.exact && combine_exact;
                Self {
                    plan,
                    exact,
                    requires_local_post_filter: !exact
                        || self.requires_local_post_filter
                        || other.requires_local_post_filter,
                }
            }
        }
    }

    /// Disjunction in the 3-valued algebra:
    /// - `OR(All, _) = All`
    /// - `OR(Nothing, x) = x`
    /// - `OR(Some(a), Some(b)) = combine(a, b)` (widening to `All` if backend cannot `OR`)
    #[must_use]
    pub fn or_with<C>(self, other: Self, combine: C) -> Self
    where
        C: FnOnce(F, F) -> (ServerQueryPlan<F>, bool),
    {
        match (self.plan, other.plan) {
            (ServerQueryPlan::All, _) if self.exact => Self::all_exact(),
            (_, ServerQueryPlan::All) if other.exact => Self::all_exact(),
            (ServerQueryPlan::All, _) | (_, ServerQueryPlan::All) => Self::unknown(),
            (ServerQueryPlan::Nothing, rhs) => Self {
                plan: rhs,
                exact: other.exact,
                requires_local_post_filter: other.requires_local_post_filter,
            },
            (lhs, ServerQueryPlan::Nothing) => Self {
                plan: lhs,
                exact: self.exact,
                requires_local_post_filter: self.requires_local_post_filter,
            },
            (ServerQueryPlan::Some(a), ServerQueryPlan::Some(b)) => {
                let (plan, combine_exact) = combine(a, b);
                let exact = self.exact && other.exact && combine_exact;
                Self {
                    plan,
                    exact,
                    requires_local_post_filter: !exact
                        || self.requires_local_post_filter
                        || other.requires_local_post_filter,
                }
            }
        }
    }

    /// Monotonic negation in the 3-valued algebra:
    /// - `NOT(All_exact) = Nothing`
    /// - `NOT(Nothing) = All_exact`
    /// - `NOT(Unknown / inexact) = Unknown (All)` — NEVER flips an over-approximation into `Nothing`!
    #[must_use]
    pub fn negate<N>(self, negate_filter: N) -> Self
    where
        N: FnOnce(F) -> Option<F>,
    {
        match self.plan {
            ServerQueryPlan::All => {
                if self.exact {
                    Self::nothing()
                } else {
                    Self::unknown()
                }
            }
            ServerQueryPlan::Nothing => {
                if self.exact {
                    Self::all_exact()
                } else {
                    Self::unknown()
                }
            }
            ServerQueryPlan::Some(f) => {
                if !self.exact {
                    return Self::unknown();
                }
                match negate_filter(f) {
                    Some(neg) => Self::exact_filter(neg),
                    None => Self::unknown(),
                }
            }
        }
    }
}

/// Negation Normal Form atom used to push `NOT` down to leaves via De Morgan's Laws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NnfAtom {
    Term(String),
    Phrase(String),
    Filter(RichFilterField, String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NnfExpr {
    True,
    False,
    Lit { atom: NnfAtom, negated: bool },
    And(Vec<NnfExpr>),
    Or(Vec<NnfExpr>),
}

pub(super) fn is_empty_atom(atom: &NnfAtom) -> bool {
    match atom {
        NnfAtom::Term(v) => v.is_empty(),
        NnfAtom::Phrase(v) | NnfAtom::Filter(_, v) => v.trim().is_empty(),
    }
}

pub(super) fn to_nnf(expr: &RichSearchExpr, negated: bool, depth: usize) -> Option<NnfExpr> {
    if depth > MAX_DEPTH {
        return None;
    }
    match expr {
        RichSearchExpr::Not { child } => to_nnf(child, !negated, depth + 1),
        RichSearchExpr::And { children } => {
            if children.is_empty() {
                return Some(if negated {
                    NnfExpr::False
                } else {
                    NnfExpr::True
                });
            }
            let mut converted = Vec::with_capacity(children.len());
            for child in children {
                let sub = to_nnf(child, negated, depth + 1)?;
                match (negated, sub) {
                    (false, NnfExpr::And(mut nested)) => converted.append(&mut nested),
                    (true, NnfExpr::Or(mut nested)) => converted.append(&mut nested),
                    (_, other) => converted.push(other),
                }
            }
            Some(if negated {
                NnfExpr::Or(converted)
            } else {
                NnfExpr::And(converted)
            })
        }
        RichSearchExpr::Or { children } => {
            if children.is_empty() {
                return Some(if negated {
                    NnfExpr::True
                } else {
                    NnfExpr::False
                });
            }
            let mut converted = Vec::with_capacity(children.len());
            for child in children {
                let sub = to_nnf(child, negated, depth + 1)?;
                match (negated, sub) {
                    (false, NnfExpr::Or(mut nested)) => converted.append(&mut nested),
                    (true, NnfExpr::And(mut nested)) => converted.append(&mut nested),
                    (_, other) => converted.push(other),
                }
            }
            Some(if negated {
                NnfExpr::And(converted)
            } else {
                NnfExpr::Or(converted)
            })
        }
        RichSearchExpr::Term { value } => Some(NnfExpr::Lit {
            atom: NnfAtom::Term(value.clone()),
            negated,
        }),
        RichSearchExpr::Phrase { value } => Some(NnfExpr::Lit {
            atom: NnfAtom::Phrase(value.clone()),
            negated,
        }),
        RichSearchExpr::Filter { field, value } => Some(NnfExpr::Lit {
            atom: NnfAtom::Filter(*field, value.clone()),
            negated,
        }),
    }
}

fn conjunction_has_contradiction(children: &[NnfExpr]) -> bool {
    for (i, lhs) in children.iter().enumerate() {
        if matches!(lhs, NnfExpr::False) {
            return true;
        }
        let NnfExpr::Lit {
            atom: a1,
            negated: n1,
        } = lhs
        else {
            continue;
        };
        for rhs in &children[i + 1..] {
            let NnfExpr::Lit {
                atom: a2,
                negated: n2,
            } = rhs
            else {
                continue;
            };
            if atoms_contradict(a1, *n1, a2, *n2) {
                return true;
            }
        }
    }
    false
}

fn atoms_contradict(a1: &NnfAtom, n1: bool, a2: &NnfAtom, n2: bool) -> bool {
    if a1 == a2 && n1 != n2 {
        return true;
    }
    if let (NnfAtom::Filter(f1, v1), NnfAtom::Filter(f2, v2)) = (a1, a2)
        && f1 == f2
        && !v1.trim().is_empty()
        && !v2.trim().is_empty()
        && matches!(
            f1,
            RichFilterField::IsUnread
                | RichFilterField::IsStarred
                | RichFilterField::HasAttachment
                | RichFilterField::IsImportant
        )
    {
        return (parse_bool_str(v1) ^ n1) != (parse_bool_str(v2) ^ n2);
    }
    false
}

pub(super) fn eval_nnf<F, L, A, O>(
    nnf: &NnfExpr,
    compile_lit: &L,
    combine_and: &A,
    combine_or: &O,
) -> CompiledServerPlan<F>
where
    L: Fn(&NnfAtom, bool) -> CompiledServerPlan<F>,
    A: Fn(F, F) -> (ServerQueryPlan<F>, bool),
    O: Fn(F, F) -> (ServerQueryPlan<F>, bool),
{
    match nnf {
        NnfExpr::True => CompiledServerPlan::all_exact(),
        NnfExpr::False => CompiledServerPlan::nothing(),
        NnfExpr::Lit { atom, negated } => compile_lit(atom, *negated),
        NnfExpr::And(children) => {
            if conjunction_has_contradiction(children) {
                return CompiledServerPlan::nothing();
            }
            let mut acc = CompiledServerPlan::all_exact();
            for child in children {
                let sub = eval_nnf(child, compile_lit, combine_and, combine_or);
                acc = acc.and_with(sub, combine_and);
                if matches!(acc.plan, ServerQueryPlan::Nothing) {
                    return CompiledServerPlan::nothing();
                }
            }
            acc
        }
        NnfExpr::Or(children) => {
            let mut acc = CompiledServerPlan::nothing();
            for child in children {
                let sub = eval_nnf(child, compile_lit, combine_and, combine_or);
                acc = acc.or_with(sub, combine_or);
                if matches!(acc.plan, ServerQueryPlan::All) && acc.exact {
                    return CompiledServerPlan::all_exact();
                }
            }
            acc
        }
    }
}

/// Compiles a [`RichSearchExpr`] into a generic 3-valued [`SearchExpr`] remote plan
/// suitable for dispatching to [`crate::MailDriver::server_search`].
#[must_use]
pub fn compile_remote_ast_plan(expr: &RichSearchExpr) -> CompiledServerPlan<SearchExpr> {
    let Some(nnf) = to_nnf(expr, false, 0) else {
        return CompiledServerPlan::unknown();
    };
    eval_nnf(
        &nnf,
        &|atom, negated| {
            if is_empty_atom(atom) {
                return if negated {
                    CompiledServerPlan::nothing()
                } else {
                    CompiledServerPlan::all_exact()
                };
            }
            let Some(core_leaf) = (match atom {
                NnfAtom::Term(v) => Some(SearchExpr::Term { value: v.clone() }),
                NnfAtom::Phrase(v) => Some(SearchExpr::Phrase { value: v.clone() }),
                NnfAtom::Filter(RichFilterField::Account | RichFilterField::Profile, _) => None,
                NnfAtom::Filter(field, v) => field.to_core_field().map(|cf| SearchExpr::Filter {
                    field: cf,
                    value: v.clone(),
                }),
            }) else {
                return CompiledServerPlan::unknown();
            };
            let expr = if negated {
                SearchExpr::Not {
                    child: Box::new(core_leaf),
                }
            } else {
                core_leaf
            };
            CompiledServerPlan::exact_filter(expr)
        },
        &|a, b| (ServerQueryPlan::Some(merge_core_and(a, b)), true),
        &|a, b| (ServerQueryPlan::Some(merge_core_or(a, b)), true),
    )
}

fn merge_core_and(a: SearchExpr, b: SearchExpr) -> SearchExpr {
    let mut children = Vec::new();
    match a {
        SearchExpr::And { children: mut c } => children.append(&mut c),
        other => children.push(other),
    }
    match b {
        SearchExpr::And { children: mut c } => children.append(&mut c),
        other => children.push(other),
    }
    SearchExpr::And { children }
}

fn merge_core_or(a: SearchExpr, b: SearchExpr) -> SearchExpr {
    let mut children = Vec::new();
    match a {
        SearchExpr::Or { children: mut c } => children.append(&mut c),
        other => children.push(other),
    }
    match b {
        SearchExpr::Or { children: mut c } => children.append(&mut c),
        other => children.push(other),
    }
    SearchExpr::Or { children }
}
