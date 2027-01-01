use std::sync::Arc;

use tonic::Code;
use xrustcore_proto::{
    Name, TypedMessage,
    xray::{
        common::protocol::User,
        core::{InboundHandlerConfig, OutboundHandlerConfig},
        proxy,
    },
};

use super::Running;
use crate::{handler::*, testing::MemoryBackend};

#[tokio::test]
async fn inbound_user_operations_round_trip_typed_accounts_and_hide_settings_on_tag_queries() {
    let mut running = Running::start(Arc::new(MemoryBackend::default()).server()).await;
    let client = &mut running.api.handler;
    let inbound = InboundHandlerConfig {
        tag: "in".into(),
        proxy_settings: Some(TypedMessage::pack(&proxy::trojan::ServerConfig::default())),
        ..Default::default()
    };
    let add = AddInboundRequest {
        inbound: Some(inbound.clone()),
    };
    client.add_inbound(add.clone()).await.unwrap();
    assert_eq!(
        client.add_inbound(add).await.unwrap_err().code(),
        Code::AlreadyExists
    );
    for is_only_tags in [false, true] {
        let response = client
            .list_inbounds(ListInboundsRequest { is_only_tags })
            .await
            .unwrap()
            .into_inner();
        let mut expected = inbound.clone();
        if is_only_tags {
            expected.proxy_settings = None;
        }
        assert_eq!(response.inbounds, [expected]);
    }

    let user = User {
        email: "hello@x".into(),
        level: 2,
        account: Some(TypedMessage::pack(&proxy::trojan::Account {
            password: "example".into(),
        })),
    };
    let req = |operation| AlterInboundRequest {
        tag: "in".into(),
        operation: Some(operation),
    };
    let add = TypedMessage::pack(&AddUserOperation {
        user: Some(user.clone()),
    });
    client.alter_inbound(req(add)).await.unwrap();
    let query = GetInboundUserRequest {
        tag: "in".into(),
        email: user.email.clone(),
    };
    let users = client
        .get_inbound_users(query.clone())
        .await
        .unwrap()
        .into_inner()
        .users;
    assert_eq!(users, std::slice::from_ref(&user));
    assert_eq!(
        client
            .get_inbound_users_count(query.clone())
            .await
            .unwrap()
            .into_inner()
            .count,
        1
    );
    let remove = TypedMessage::pack(&RemoveUserOperation { email: user.email });
    client.alter_inbound(req(remove)).await.unwrap();
    assert_eq!(
        client
            .get_inbound_users(query)
            .await
            .unwrap()
            .into_inner()
            .users,
        [User::default()]
    );
    client
        .remove_inbound(RemoveInboundRequest { tag: "in".into() })
        .await
        .unwrap();
    assert!(
        client
            .list_inbounds(ListInboundsRequest::default())
            .await
            .unwrap()
            .into_inner()
            .inbounds
            .is_empty()
    );
    running.shutdown().await;
}

#[tokio::test]
async fn outbounds_delegate_and_unsupported_operations_have_a_status() {
    let mut running = Running::start(Arc::new(MemoryBackend::default()).server()).await;
    let client = &mut running.api.handler;
    let outbound = OutboundHandlerConfig {
        tag: "direct".into(),
        proxy_settings: Some(TypedMessage::pack(&proxy::freedom::Config::default())),
        ..Default::default()
    };
    client
        .add_outbound(AddOutboundRequest {
            outbound: Some(outbound.clone()),
        })
        .await
        .unwrap();
    assert_eq!(
        client
            .list_outbounds(ListOutboundsRequest {})
            .await
            .unwrap()
            .into_inner()
            .outbounds,
        [outbound]
    );
    let error = client
        .alter_outbound(AlterOutboundRequest {
            tag: "direct".into(),
            operation: Some(TypedMessage::pack(&RemoveUserOperation::default())),
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Unknown);
    assert_eq!(
        error.message(),
        "app/proxyman/command: not an outbound operation"
    );
    let remove = RemoveOutboundRequest {
        tag: "direct".into(),
    };
    client.remove_outbound(remove.clone()).await.unwrap();
    assert_eq!(
        client.remove_outbound(remove).await.unwrap_err().code(),
        Code::NotFound
    );
    running.shutdown().await;
}

#[tokio::test]
async fn malformed_operation_envelopes_and_absent_messages_are_rejected_without_panics() {
    let mut running = Running::start(Arc::new(MemoryBackend::default()).server()).await;
    let client = &mut running.api.handler;
    assert_eq!(
        client
            .add_inbound(AddInboundRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::Unknown
    );
    assert_eq!(
        client
            .add_outbound(AddOutboundRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::Unknown
    );
    assert_eq!(
        client
            .remove_inbound(RemoveInboundRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .alter_outbound(AlterOutboundRequest {
                tag: "out".into(),
                operation: None
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unknown
    );
    let unknown = "app/proxyman/command: unknown operation > proto: not found";
    let malformed =
        "app/proxyman/command: unknown operation > proto: cannot parse invalid wire-format data";
    for (operation, message) in [
        (None, unknown),
        (Some(TypedMessage::default()), unknown),
        (
            Some(TypedMessage::pack(&User::default())),
            "app/proxyman/command: not an inbound operation",
        ),
        (
            Some(TypedMessage {
                r#type: AddUserOperation::full_name(),
                value: vec![0x80; 1024],
            }),
            malformed,
        ),
        (
            Some(TypedMessage {
                r#type: RemoveUserOperation::full_name(),
                value: vec![10, 1, 0xff],
            }),
            malformed,
        ),
    ] {
        let error = client
            .alter_inbound(AlterInboundRequest {
                tag: "in".into(),
                operation,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unknown);
        assert_eq!(error.message(), message);
    }
    client
        .list_outbounds(ListOutboundsRequest {})
        .await
        .unwrap();
    running.shutdown().await;
}
