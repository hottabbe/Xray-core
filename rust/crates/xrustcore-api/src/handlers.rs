use std::sync::Arc;

use tonic::{Request, Response, Status, async_trait};
use xrustcore_proto::{
    Name, TypedMessage,
    xray::{
        common::protocol::User,
        core::{InboundHandlerConfig, OutboundHandlerConfig},
    },
};

use crate::{ApiResult, handler::handler_service_server::HandlerService, handler::*};

/// Dynamic handlers owned by the instance. The adapter decodes operation
/// envelopes; the manager validates the proxy-specific settings and accounts.
#[async_trait]
pub trait HandlerBackend: Send + Sync {
    async fn add_inbound(&self, _inbound: InboundHandlerConfig) -> ApiResult<()> {
        Err(Status::unimplemented("AddInbound not enabled"))
    }

    async fn remove_inbound(&self, _tag: &str) -> ApiResult<()> {
        Err(Status::unimplemented("RemoveInbound not enabled"))
    }

    async fn list_inbounds(&self, _only_tags: bool) -> ApiResult<Vec<InboundHandlerConfig>> {
        Err(Status::unimplemented("ListInbounds not enabled"))
    }

    async fn add_user(&self, _tag: &str, _user: User) -> ApiResult<()> {
        Err(Status::unimplemented("AddUser not enabled"))
    }

    async fn remove_user(&self, _tag: &str, _email: &str) -> ApiResult<()> {
        Err(Status::unimplemented("RemoveUser not enabled"))
    }

    /// An empty email asks for every user of this inbound.
    async fn inbound_users(&self, _tag: &str, _email: &str) -> ApiResult<Vec<User>> {
        Err(Status::unimplemented("GetInboundUsers not enabled"))
    }

    async fn inbound_users_count(&self, tag: &str) -> ApiResult<i64> {
        Ok(self.inbound_users(tag, "").await?.len() as i64)
    }

    async fn add_outbound(&self, _outbound: OutboundHandlerConfig) -> ApiResult<()> {
        Err(Status::unimplemented("AddOutbound not enabled"))
    }

    async fn remove_outbound(&self, _tag: &str) -> ApiResult<()> {
        Err(Status::unimplemented("RemoveOutbound not enabled"))
    }

    /// No concrete OutboundOperation is defined by the reference schemas.
    async fn alter_outbound(&self, _tag: &str, _operation: TypedMessage) -> ApiResult<()> {
        Err(Status::unimplemented("no supported outbound operations"))
    }

    /// Exclude the commander's synthetic gRPC outbound.
    async fn list_outbounds(&self) -> ApiResult<Vec<OutboundHandlerConfig>> {
        Err(Status::unimplemented("ListOutbounds not enabled"))
    }
}

pub(crate) struct Handlers(pub Arc<dyn HandlerBackend>);

fn tag(value: &str) -> ApiResult<&str> {
    if value.is_empty() {
        return Err(Status::invalid_argument("missing handler tag"));
    }
    Ok(value)
}

fn operation(value: Option<TypedMessage>) -> ApiResult<TypedMessage> {
    value
        .filter(|v| !v.r#type.is_empty())
        .ok_or_else(|| Status::invalid_argument("missing operation"))
}

#[async_trait]
impl HandlerService for Handlers {
    async fn add_inbound(
        &self,
        request: Request<AddInboundRequest>,
    ) -> ApiResult<Response<AddInboundResponse>> {
        let inbound = request
            .into_inner()
            .inbound
            .ok_or_else(|| Status::invalid_argument("missing inbound"))?;
        self.0.add_inbound(inbound).await?;
        Ok(Response::new(AddInboundResponse {}))
    }

    async fn remove_inbound(
        &self,
        request: Request<RemoveInboundRequest>,
    ) -> ApiResult<Response<RemoveInboundResponse>> {
        self.0.remove_inbound(tag(&request.get_ref().tag)?).await?;
        Ok(Response::new(RemoveInboundResponse {}))
    }

    async fn alter_inbound(
        &self,
        request: Request<AlterInboundRequest>,
    ) -> ApiResult<Response<AlterInboundResponse>> {
        let req = request.into_inner();
        let tag = tag(&req.tag)?;
        let op = operation(req.operation)?;
        if op.r#type == AddUserOperation::full_name() {
            let user = op
                .unpack::<AddUserOperation>()
                .map_err(|_| Status::invalid_argument("invalid AddUserOperation"))?
                .user
                .ok_or_else(|| Status::invalid_argument("missing user"))?;
            if user.account.as_ref().is_none_or(|a| a.r#type.is_empty()) {
                return Err(Status::invalid_argument("missing user account"));
            }
            self.0.add_user(tag, user).await?;
        } else if op.r#type == RemoveUserOperation::full_name() {
            let op = op
                .unpack::<RemoveUserOperation>()
                .map_err(|_| Status::invalid_argument("invalid RemoveUserOperation"))?;
            if op.email.is_empty() {
                return Err(Status::invalid_argument("missing user email"));
            }
            self.0.remove_user(tag, &op.email).await?;
        } else {
            return Err(Status::invalid_argument("not an inbound operation"));
        }
        Ok(Response::new(AlterInboundResponse {}))
    }

    async fn list_inbounds(
        &self,
        request: Request<ListInboundsRequest>,
    ) -> ApiResult<Response<ListInboundsResponse>> {
        let only_tags = request.into_inner().is_only_tags;
        let mut inbounds = self.0.list_inbounds(only_tags).await?;
        if only_tags {
            for inbound in &mut inbounds {
                inbound.receiver_settings = None;
                inbound.proxy_settings = None;
            }
        }
        Ok(Response::new(ListInboundsResponse { inbounds }))
    }

    async fn get_inbound_users(
        &self,
        request: Request<GetInboundUserRequest>,
    ) -> ApiResult<Response<GetInboundUserResponse>> {
        let req = request.into_inner();
        let users = self.0.inbound_users(tag(&req.tag)?, &req.email).await?;
        Ok(Response::new(GetInboundUserResponse { users }))
    }

    async fn get_inbound_users_count(
        &self,
        request: Request<GetInboundUserRequest>,
    ) -> ApiResult<Response<GetInboundUsersCountResponse>> {
        let count = self
            .0
            .inbound_users_count(tag(&request.get_ref().tag)?)
            .await?;
        Ok(Response::new(GetInboundUsersCountResponse { count }))
    }

    async fn add_outbound(
        &self,
        request: Request<AddOutboundRequest>,
    ) -> ApiResult<Response<AddOutboundResponse>> {
        let outbound = request
            .into_inner()
            .outbound
            .ok_or_else(|| Status::invalid_argument("missing outbound"))?;
        self.0.add_outbound(outbound).await?;
        Ok(Response::new(AddOutboundResponse {}))
    }

    async fn remove_outbound(
        &self,
        request: Request<RemoveOutboundRequest>,
    ) -> ApiResult<Response<RemoveOutboundResponse>> {
        self.0.remove_outbound(tag(&request.get_ref().tag)?).await?;
        Ok(Response::new(RemoveOutboundResponse {}))
    }

    async fn alter_outbound(
        &self,
        request: Request<AlterOutboundRequest>,
    ) -> ApiResult<Response<AlterOutboundResponse>> {
        let req = request.into_inner();
        self.0
            .alter_outbound(tag(&req.tag)?, operation(req.operation)?)
            .await?;
        Ok(Response::new(AlterOutboundResponse {}))
    }

    async fn list_outbounds(
        &self,
        _: Request<ListOutboundsRequest>,
    ) -> ApiResult<Response<ListOutboundsResponse>> {
        let outbounds = self.0.list_outbounds().await?;
        Ok(Response::new(ListOutboundsResponse { outbounds }))
    }
}
