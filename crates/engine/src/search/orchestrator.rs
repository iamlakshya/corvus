//! Hybrid search, remote server-search dispatch, and scoped message indexing
//! orchestration for [`ScopedSearch`].

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use core_model::{
    AccountId, CorvusError, Message, MessageBody, MessageId, PermissionSet, ProfileId,
    SearchMode as CoreSearchMode, SearchQueryAst,
};
use storage_core::{LocatorKind, MessageListFilter, QueryEmbedding, RrfConfig};

use crate::audit::{ensure_active_principal, require_capability};
use crate::drivers::DriverCtx;
use crate::search::enrich::{
    build_embedding_document, extract_indexable_body, filter_and_enrich, format_participants_text,
    load_account_contexts,
};
use crate::search::parser::{
    DiagnosticSeverity, ParseDiagnostic, ParsedSearchQuery, parse_search_query,
};
use crate::search::server_algebra::{CompiledServerPlan, ServerQueryPlan, compile_remote_ast_plan};
use crate::search::{
    CorvusResult, IndexMessageOutcome, MAX_SEARCH_LIMIT, RawCandidate, ScopedSearch, SearchMode,
    SearchRequest, SearchResponse,
};

impl ScopedSearch<'_> {
    /// Executes a lexical, semantic, hybrid RRF, or remote server search within
    /// the caller's pre-resolved [`crate::ScopedWorkspace`].
    pub async fn search(&self, request: SearchRequest) -> CorvusResult<SearchResponse> {
        ensure_active_principal(self.workspace.principal())?;

        let limit = request.limit.clamp(1, MAX_SEARCH_LIMIT);
        let parsed = parse_search_query(&request.query);
        if let Some(err_diag) = parsed.first_error() {
            return Err(CorvusError::Validation {
                code: err_diag.code.clone(),
                detail: err_diag.message.clone(),
            });
        }
        let mut diagnostics = parsed.diagnostics.clone();

        let target_accounts = self
            .resolve_target_accounts(&request.account_ids, request.profile_id)
            .await?;

        let parsed_ast = parsed.to_ast(
            request.mode.to_core_mode(),
            target_accounts.clone(),
            request.profile_id,
            request.include_spam_trash,
            limit,
            request.cursor.clone(),
        );

        if target_accounts.is_empty() {
            return Ok(SearchResponse {
                hits: Vec::new(),
                parsed_ast,
                mode_requested: request.mode,
                mode_executed: request.mode,
                degraded_to_lexical: false,
                diagnostics,
                next_cursor: None,
                has_more: false,
                total_estimate: Some(0),
            });
        }

        // Storage adapters union `profile_id` into `account_ids`; strip `profile_id` on the
        // storage-facing AST so unauthorized accounts in a shared profile are never queried.
        let mut storage_ast = parsed_ast.clone();
        storage_ast.profile_id = None;
        if storage_ast.expr.is_none() && parsed.rich_expr.is_some() {
            storage_ast.raw_query.clear();
        }

        let account_contexts = load_account_contexts(self.workspace, &target_accounts).await?;
        let candidate_limit = limit.saturating_mul(5).max(100);

        let (candidates, mode_executed, degraded_to_lexical) = match request.mode {
            SearchMode::Lexical => {
                let cands = self
                    .retrieve_lexical(&parsed, &storage_ast, &target_accounts, candidate_limit)
                    .await?;
                (cands, SearchMode::Lexical, false)
            }
            SearchMode::Semantic => {
                let cands = self
                    .retrieve_semantic(&parsed, &target_accounts, candidate_limit)
                    .await?;
                (cands, SearchMode::Semantic, false)
            }
            SearchMode::Hybrid => {
                self.retrieve_hybrid(
                    &parsed,
                    &storage_ast,
                    &target_accounts,
                    request.rrf_config.unwrap_or_default(),
                    candidate_limit,
                )
                .await?
            }
            SearchMode::Remote => {
                let cands = self
                    .retrieve_remote(
                        &parsed,
                        &parsed_ast,
                        &target_accounts,
                        &mut diagnostics,
                        candidate_limit,
                    )
                    .await?;
                (cands, SearchMode::Remote, false)
            }
        };

        let hits = filter_and_enrich(
            self.workspace,
            candidates,
            &parsed,
            &account_contexts,
            request.include_spam_trash,
            limit as usize,
        )
        .await?;

        let total = Some(hits.len() as u64);
        Ok(SearchResponse {
            hits,
            parsed_ast,
            mode_requested: request.mode,
            mode_executed,
            degraded_to_lexical,
            diagnostics,
            next_cursor: None,
            has_more: false,
            total_estimate: total,
        })
    }

    /// Loads `message_id` and its optional body from `MailStore`, verifies caller
    /// visibility & `MAIL_READ`, and indexes both lexical text and (when an
    /// [`crate::EmbeddingProvider`] is configured on [`crate::CorvusEngine`]) its vector embedding.
    pub async fn index_message(
        &self,
        account_id: AccountId,
        message_id: MessageId,
    ) -> CorvusResult<IndexMessageOutcome> {
        let message = self
            .authorize_and_load_visible_message(account_id, message_id, "search.index_message")
            .await?;
        let body = self
            .workspace
            .storage()
            .mail
            .get_message_body(message_id)
            .await?;

        self.index_loaded_message(&message, body.as_ref()).await
    }

    /// Indexes an already-loaded [`Message`] and optional [`MessageBody`] after
    /// enforcing `MAIL_READ` and strict container visibility.
    pub async fn index_message_record(
        &self,
        message: &Message,
        body: Option<&MessageBody>,
    ) -> CorvusResult<IndexMessageOutcome> {
        self.authorize_message_index_access(
            message.account_id,
            message.id,
            &message.container_ids,
            "search.index_message",
        )
        .await?;

        self.index_loaded_message(message, body).await
    }

    /// Removes both lexical and vector index entries for `message_id` after enforcing
    /// account ownership, `MAIL_READ`, and strict container visibility.
    pub async fn remove_message_index(
        &self,
        account_id: AccountId,
        message_id: MessageId,
    ) -> CorvusResult<()> {
        let _ = self
            .authorize_and_load_visible_message(account_id, message_id, "search.remove_index")
            .await?;
        self.workspace
            .storage()
            .search
            .remove_message_index(message_id)
            .await?;
        Ok(())
    }

    async fn authorize_and_load_visible_message(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        operation: &str,
    ) -> CorvusResult<Message> {
        let principal = self.workspace.principal();
        let (_, effective) = self
            .workspace
            .resolve_account_permissions(account_id)
            .await?;
        require_capability(
            self.workspace.storage(),
            principal,
            account_id,
            &effective,
            PermissionSet::MAIL_READ,
            operation,
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let virtual_ids = self
            .workspace
            .engine()
            .virtual_container_ids(account_id)
            .await?;
        self.workspace
            .storage()
            .mail
            .get_message(message_id)
            .await?
            .filter(|m| {
                m.account_id == account_id
                    && principal
                        .scope
                        .is_message_visible(&m.container_ids, &virtual_ids)
            })
            .ok_or_else(|| CorvusError::NotFound {
                resource: "message",
                id: message_id.to_string(),
            })
    }

    async fn authorize_message_index_access(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        container_ids: &[core_model::ContainerId],
        operation: &str,
    ) -> CorvusResult<()> {
        let principal = self.workspace.principal();
        let (_, effective) = self
            .workspace
            .resolve_account_permissions(account_id)
            .await?;
        require_capability(
            self.workspace.storage(),
            principal,
            account_id,
            &effective,
            PermissionSet::MAIL_READ,
            operation,
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let virtual_ids = self
            .workspace
            .engine()
            .virtual_container_ids(account_id)
            .await?;
        if !principal
            .scope
            .is_message_visible(container_ids, &virtual_ids)
        {
            return Err(CorvusError::NotFound {
                resource: "message",
                id: message_id.to_string(),
            });
        }
        Ok(())
    }

    async fn index_loaded_message(
        &self,
        message: &Message,
        body: Option<&MessageBody>,
    ) -> CorvusResult<IndexMessageOutcome> {
        let subject = message.subject.as_deref().unwrap_or("");
        let body_text = extract_indexable_body(message, body);
        let participants_text = format_participants_text(message);

        self.workspace
            .storage()
            .search
            .index_message_lexical(
                message.account_id,
                message.id,
                subject,
                &body_text,
                &participants_text,
            )
            .await?;

        let mut embedding_indexed = false;
        let mut embedding_model_id = None;

        if let Some(provider) = self.workspace.engine().embedding_provider() {
            let embed_input = build_embedding_document(subject, &participants_text, &body_text);
            if !embed_input.is_empty() {
                let vectors = provider.embed_batch(&[embed_input]).await?;
                if let Some(vec) = vectors.first() {
                    self.workspace
                        .storage()
                        .search
                        .upsert_message_embedding(
                            message.account_id,
                            message.id,
                            provider.model_id(),
                            vec,
                        )
                        .await?;
                    embedding_indexed = true;
                    embedding_model_id = Some(provider.model_id().to_owned());
                }
            }
        }

        Ok(IndexMessageOutcome {
            message_id: message.id,
            account_id: message.account_id,
            lexical_indexed: true,
            embedding_indexed,
            embedding_model_id,
        })
    }

    async fn resolve_target_accounts(
        &self,
        explicit_accounts: &[AccountId],
        profile_id: Option<ProfileId>,
    ) -> CorvusResult<Vec<AccountId>> {
        let principal = self.workspace.principal();
        let explicit_mode = !explicit_accounts.is_empty();

        let requested: BTreeSet<AccountId> = if explicit_mode {
            explicit_accounts.iter().copied().collect()
        } else {
            self.workspace
                .accounts()
                .list_accounts(profile_id)
                .await?
                .into_iter()
                .map(|acc| acc.id)
                .collect()
        };

        let mut authorized = Vec::with_capacity(requested.len());
        let mut first_denial: Option<CorvusError> = None;

        for aid in requested {
            let (_, effective) = self.workspace.resolve_account_permissions(aid).await?;
            match require_capability(
                self.workspace.storage(),
                principal,
                aid,
                &effective,
                PermissionSet::MAIL_READ,
                "search.execute",
                "account",
                Some(&aid.to_string()),
            )
            .await
            {
                Ok(()) => authorized.push(aid),
                Err(err) => {
                    if explicit_mode {
                        return Err(err);
                    }
                    if first_denial.is_none() {
                        first_denial = Some(err);
                    }
                }
            }
        }

        if authorized.is_empty()
            && let Some(err) = first_denial
        {
            return Err(err);
        }

        // When BOTH explicit `account_ids` and `profile_id` are supplied, intersect them
        // so narrowing filters can never widen the target account set.
        if explicit_mode && let Some(pid) = profile_id {
            let profile_accounts: BTreeSet<AccountId> = self
                .workspace
                .accounts()
                .list_accounts(Some(pid))
                .await?
                .into_iter()
                .map(|acc| acc.id)
                .collect();
            authorized.retain(|aid| profile_accounts.contains(aid));
        }

        Ok(authorized)
    }

    async fn retrieve_lexical(
        &self,
        parsed: &ParsedSearchQuery,
        storage_ast: &SearchQueryAst,
        target_accounts: &[AccountId],
        candidate_limit: u32,
    ) -> CorvusResult<Vec<RawCandidate>> {
        // When a rich query (e.g. `bcc:`, `is:important`, `rfc822msgid:`, or `NOT bcc:...`)
        // projects to `None` in core `SearchExpr`, scan local messages directly so FTS never
        // drops matches by tokenizing unprojected operator syntax as literal words.
        if storage_ast.expr.is_none() && parsed.rich_expr.is_some() {
            return self
                .scan_local_messages_fallback(target_accounts, candidate_limit)
                .await;
        }

        let lexical_hits = self
            .workspace
            .storage()
            .search
            .search_lexical(storage_ast, candidate_limit)
            .await?;

        Ok(lexical_hits
            .into_iter()
            .map(|hit| RawCandidate {
                message_id: hit.message_id,
                account_id: hit.account_id,
                score: hit.bm25_score,
                lexical_rank: Some(hit.rank),
                semantic_rank: None,
                matched_remotely: false,
                semantic_only: false,
            })
            .collect())
    }

    async fn retrieve_semantic(
        &self,
        parsed: &ParsedSearchQuery,
        target_accounts: &[AccountId],
        candidate_limit: u32,
    ) -> CorvusResult<Vec<RawCandidate>> {
        let provider = self
            .workspace
            .engine()
            .embedding_provider()
            .ok_or_else(|| CorvusError::Validation {
                code: "search.embedding_provider_unavailable".to_owned(),
                detail: "semantic search requires an EmbeddingProvider configured on CorvusEngine"
                    .to_owned(),
            })?;

        let query_text = parsed.semantic_text();
        if query_text.is_empty() {
            return Ok(Vec::new());
        }

        let vectors = provider.embed_batch(&[query_text]).await?;
        let Some(query_vec) = vectors.first() else {
            return Ok(Vec::new());
        };

        let hits = self
            .workspace
            .storage()
            .search
            .search_vector(
                target_accounts,
                QueryEmbedding {
                    model_id: provider.model_id(),
                    vector: query_vec,
                },
                candidate_limit,
            )
            .await?;

        Ok(hits
            .into_iter()
            .map(|h| RawCandidate {
                message_id: h.message_id,
                account_id: h.account_id,
                score: h.cosine_similarity,
                lexical_rank: None,
                semantic_rank: Some(h.rank),
                matched_remotely: false,
                semantic_only: true,
            })
            .collect())
    }

    async fn retrieve_hybrid(
        &self,
        parsed: &ParsedSearchQuery,
        storage_ast: &SearchQueryAst,
        target_accounts: &[AccountId],
        rrf_config: RrfConfig,
        candidate_limit: u32,
    ) -> CorvusResult<(Vec<RawCandidate>, SearchMode, bool)> {
        let Some(provider) = self.workspace.engine().embedding_provider() else {
            let cands = self
                .retrieve_lexical(parsed, storage_ast, target_accounts, candidate_limit)
                .await?;
            return Ok((cands, SearchMode::Lexical, true));
        };

        let query_text = parsed.semantic_text();
        if query_text.is_empty() {
            let cands = self
                .retrieve_lexical(parsed, storage_ast, target_accounts, candidate_limit)
                .await?;
            return Ok((cands, SearchMode::Lexical, false));
        }

        let vectors = provider.embed_batch(&[query_text]).await?;
        let query_embedding = vectors.first().map(|v| QueryEmbedding {
            model_id: provider.model_id(),
            vector: v.as_slice(),
        });

        let fused = self
            .workspace
            .storage()
            .search
            .search_hybrid(storage_ast, query_embedding, &rrf_config, candidate_limit)
            .await?;

        let candidates = fused
            .into_iter()
            .map(|h| RawCandidate {
                message_id: h.message_id,
                account_id: h.account_id,
                score: h.score,
                lexical_rank: h.lexical_rank,
                semantic_rank: h.semantic_rank,
                matched_remotely: false,
                semantic_only: h.lexical_rank.is_none() && h.semantic_rank.is_some(),
            })
            .collect();

        Ok((candidates, SearchMode::Hybrid, false))
    }

    async fn retrieve_remote(
        &self,
        parsed: &ParsedSearchQuery,
        ast: &SearchQueryAst,
        target_accounts: &[AccountId],
        diagnostics: &mut Vec<ParseDiagnostic>,
        candidate_limit: u32,
    ) -> CorvusResult<Vec<RawCandidate>> {
        let compiled_plan = match &parsed.rich_expr {
            Some(rich) => compile_remote_ast_plan(rich),
            None => CompiledServerPlan::all_exact(),
        };

        let remote_expr = match compiled_plan.plan {
            ServerQueryPlan::Nothing => return Ok(Vec::new()),
            ServerQueryPlan::All => None,
            ServerQueryPlan::Some(expr) => Some(expr),
        };

        let mut candidates = Vec::new();
        let mut seen = HashSet::new();

        for &aid in target_accounts {
            let Some(driver) = self.workspace.drivers().mail_driver(aid) else {
                diagnostics.push(ParseDiagnostic {
                    code: "search.remote_driver_missing".to_owned(),
                    message: format!("no mail driver registered for account '{aid}'"),
                    span: None,
                    severity: DiagnosticSeverity::Warning,
                });
                continue;
            };
            if !driver.capabilities().supports_server_search {
                diagnostics.push(ParseDiagnostic {
                    code: "search.remote_unsupported".to_owned(),
                    message: format!(
                        "upstream mail driver for account '{aid}' does not support server search"
                    ),
                    span: None,
                    severity: DiagnosticSeverity::Warning,
                });
                continue;
            }

            let remote_ast = SearchQueryAst {
                raw_query: if remote_expr.is_none() {
                    String::new()
                } else {
                    ast.raw_query.clone()
                },
                mode: CoreSearchMode::Server,
                expr: remote_expr.clone(),
                account_ids: vec![aid],
                profile_id: None,
                include_spam_trash: ast.include_spam_trash,
                limit: candidate_limit,
                cursor: ast.cursor.clone(),
            };

            let ctx = DriverCtx::new(aid, Arc::clone(self.workspace.runtime()));
            let remote_ids = driver.server_search(&ctx, &remote_ast).await?;

            for (idx, remote_id) in remote_ids.into_iter().enumerate() {
                if let Some(mid) = self.resolve_remote_message_id(aid, &remote_id).await?
                    && seen.insert(mid)
                {
                    candidates.push(RawCandidate {
                        message_id: mid,
                        account_id: aid,
                        score: 1.0_f32 / (1.0_f32 + idx as f32),
                        lexical_rank: None,
                        semantic_rank: None,
                        matched_remotely: true,
                        semantic_only: false,
                    });
                }
            }
        }

        Ok(candidates)
    }

    async fn resolve_remote_message_id(
        &self,
        account_id: AccountId,
        remote_id: &str,
    ) -> CorvusResult<Option<MessageId>> {
        if let Some(loc) = self
            .workspace
            .storage()
            .mail
            .resolve_entity_by_remote_locator(account_id, LocatorKind::Message, remote_id, None)
            .await?
            && let Ok(mid) = loc.entity_id.parse::<MessageId>()
        {
            return Ok(Some(mid));
        }
        Ok(remote_id.parse::<MessageId>().ok())
    }

    async fn scan_local_messages_fallback(
        &self,
        target_accounts: &[AccountId],
        candidate_limit: u32,
    ) -> CorvusResult<Vec<RawCandidate>> {
        let page = self
            .workspace
            .storage()
            .mail
            .list_messages(&MessageListFilter {
                account_ids: target_accounts.to_vec(),
                include_virtual: true,
                limit: candidate_limit,
                ..MessageListFilter::default()
            })
            .await?;

        Ok(page
            .items
            .into_iter()
            .enumerate()
            .map(|(idx, msg)| RawCandidate {
                message_id: msg.id,
                account_id: msg.account_id,
                score: 1.0_f32 / (1.0_f32 + idx as f32),
                lexical_rank: Some(idx + 1),
                semantic_rank: None,
                matched_remotely: false,
                semantic_only: false,
            })
            .collect())
    }
}
