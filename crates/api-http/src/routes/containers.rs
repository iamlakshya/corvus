//! Mail containers and labels CRUD endpoints under `/v1/accounts/{acc}`.

use axum::Json;
use axum::extract::Path;
use axum::http::StatusCode;
use core_model::{AccountId, ContainerId, LabelId};
use engine::{ContainerCreateInput, ContainerUpdateInput};

use crate::auth::AuthContext;
use crate::dto::{
    ContainerDto, CreateContainerRequest, CreateLabelRequest, DeleteResponse, LabelDto,
    UpdateContainerRequest, UpdateLabelRequest, parse_container_role,
};
use crate::problem::{ApiError, parse_id, parse_optional_id};

/// Lists mail containers for `acc` visible to the caller.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/containers",
    tag = "Containers & Labels",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Visible mail containers", body = [ContainerDto]),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Account not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_containers(
    auth: AuthContext,
    Path(acc): Path<String>,
) -> Result<Json<Vec<ContainerDto>>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let containers = mail.list_containers().await?;
    Ok(Json(
        containers.into_iter().map(ContainerDto::from).collect(),
    ))
}

/// Creates a new mail container within `acc`.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/containers",
    tag = "Containers & Labels",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = CreateContainerRequest,
    responses(
        (status = 201, description = "Container created", body = ContainerDto),
        (status = 403, description = "Missing mail:containers:write capability", body = crate::problem::ProblemDetails),
        (status = 422, description = "Validation failed", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_container(
    auth: AuthContext,
    Path(acc): Path<String>,
    Json(req): Json<CreateContainerRequest>,
) -> Result<(StatusCode, Json<ContainerDto>), ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let role = req.role.as_deref().map(parse_container_role).transpose()?;
    let mail = auth.workspace.mail(acc_id).await?;
    let created = mail
        .create_container(ContainerCreateInput {
            name: req.name,
            parent_remote_id: req.parent_remote_id,
            role,
            color: req.color,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(ContainerDto::from(created))))
}

/// Renames, recolors, hides, or changes the role of a container. Fields left out stay as they are.
#[utoipa::path(
    patch,
    path = "/v1/accounts/{acc}/containers/{id}",
    tag = "Containers & Labels",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Container ID (mbx_...)")
    ),
    request_body = UpdateContainerRequest,
    responses(
        (status = 200, description = "Container updated", body = ContainerDto),
        (status = 403, description = "Missing mail:containers:write capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Container not found", body = crate::problem::ProblemDetails),
        (status = 422, description = "Validation failed", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_container(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<UpdateContainerRequest>,
) -> Result<Json<ContainerDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let container_id: ContainerId = parse_id(&id)?;
    let role = req.role.as_deref().map(parse_container_role).transpose()?;
    let mail = auth.workspace.mail(acc_id).await?;
    let container = mail
        .update_container(
            container_id,
            ContainerUpdateInput {
                name: req.name,
                role_override: role.map(Some),
                visible: req.visible,
                oldest_first: req.oldest_first,
                color: req.color.map(Some),
                ..ContainerUpdateInput::default()
            },
        )
        .await?;
    Ok(Json(container.into()))
}

/// Deletes a container. Its messages are kept, but leave it.
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/containers/{id}",
    tag = "Containers & Labels",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Container ID (mbx_...)")
    ),
    responses(
        (status = 200, description = "Container deleted", body = DeleteResponse),
        (status = 403, description = "Missing mail:containers:write capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Container not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_container(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let container_id: ContainerId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let deleted = mail.delete_container(container_id).await?;
    Ok(Json(DeleteResponse { deleted, id }))
}

/// Lists labels for `acc` visible to the caller.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/labels",
    tag = "Containers & Labels",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Visible user labels", body = [LabelDto]),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_labels(
    auth: AuthContext,
    Path(acc): Path<String>,
) -> Result<Json<Vec<LabelDto>>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let labels = mail.list_labels().await?;
    Ok(Json(labels.into_iter().map(LabelDto::from).collect()))
}

/// Creates a new user label on `acc`.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/labels",
    tag = "Containers & Labels",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = CreateLabelRequest,
    responses(
        (status = 201, description = "Label created", body = LabelDto),
        (status = 403, description = "Missing mail:label capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_label(
    auth: AuthContext,
    Path(acc): Path<String>,
    Json(req): Json<CreateLabelRequest>,
) -> Result<(StatusCode, Json<LabelDto>), ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let container_id: Option<ContainerId> = parse_optional_id(req.container_id.as_deref())?;
    let mail = auth.workspace.mail(acc_id).await?;
    let label = mail.create_label(req.name, req.color, container_id).await?;
    Ok((StatusCode::CREATED, Json(LabelDto::from(label))))
}

/// Renames or recolors a label. Fields left out stay as they are.
#[utoipa::path(
    patch,
    path = "/v1/accounts/{acc}/labels/{id}",
    tag = "Containers & Labels",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Label ID (lbl_...)")
    ),
    request_body = UpdateLabelRequest,
    responses(
        (status = 200, description = "Label updated", body = LabelDto),
        (status = 403, description = "Missing mail:label capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Label not found", body = crate::problem::ProblemDetails),
        (status = 422, description = "Validation failed", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_label(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<UpdateLabelRequest>,
) -> Result<Json<LabelDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let label_id: LabelId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let label = mail.update_label(label_id, req.name, req.color).await?;
    Ok(Json(label.into()))
}

/// Deletes a user label from `acc`.
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/labels/{id}",
    tag = "Containers & Labels",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Label ID (lbl_...)")
    ),
    responses(
        (status = 200, description = "Label deleted", body = DeleteResponse),
        (status = 403, description = "Missing mail:label capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Label not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_label(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let label_id: LabelId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let deleted = mail.delete_label(label_id).await?;
    Ok(Json(DeleteResponse { deleted, id }))
}
