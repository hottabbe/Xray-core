use std::{collections::BTreeMap, sync::Arc, time::Instant};

use tonic::{Request, Response, Status, async_trait};
use xrustcore_apps::stats::{Direction, StatsRegistry, user_online, user_traffic};

use crate::{ApiResult, stats::stats_service_server::StatsService, stats::*};

/// Email -> IP -> last seen (Unix seconds). An empty map for an email means
/// a registered, currently offline user; missing means unknown to the manager.
pub type OnlineUsers = BTreeMap<String, BTreeMap<String, i64>>;

/// A registry supplies traffic and online snapshots. A runtime may override
/// how these snapshots and process metrics are collected.
#[async_trait]
pub trait StatsBackend: Send + Sync {
    fn counters(&self) -> &StatsRegistry;

    /// If `email` is set, only that user's entry is needed.
    async fn online(&self, _email: Option<&str>) -> ApiResult<OnlineUsers> {
        Err(Status::unimplemented("online statistics not enabled"))
    }

    /// NumGoroutine counts live Tokio tasks. Leave Go-specific GC/heap
    /// counters at zero unless the runtime supplies its own metrics.
    async fn system_stats(&self, uptime: u32) -> ApiResult<SysStatsResponse> {
        let num_goroutine = tokio::runtime::Handle::try_current().map_or(0, |runtime| {
            u32::try_from(runtime.metrics().num_alive_tasks()).unwrap_or(u32::MAX)
        });
        Ok(SysStatsResponse {
            uptime,
            num_goroutine,
            ..Default::default()
        })
    }
}

#[async_trait]
impl StatsBackend for StatsRegistry {
    fn counters(&self) -> &StatsRegistry {
        self
    }

    async fn online(&self, email: Option<&str>) -> ApiResult<OnlineUsers> {
        Ok(self.online_snapshot(email))
    }
}

pub(crate) struct Statistics {
    pub backend: Arc<dyn StatsBackend>,
    pub started: Instant,
}

fn missing(name: &str) -> Status {
    Status::not_found(format!("{name} not found."))
}

impl Statistics {
    fn read(&self, name: &str, reset: bool) -> Option<i64> {
        let counter = self.backend.counters().get(name)?;
        Some(if reset {
            counter.set(0)
        } else {
            counter.value()
        })
    }

    async fn ips(&self, name: &str) -> ApiResult<BTreeMap<String, i64>> {
        let email = name
            .strip_prefix("user>>>")
            .and_then(|s| s.strip_suffix(">>>online"))
            .ok_or_else(|| missing(name))?;
        self.backend
            .online(Some(email))
            .await?
            .remove(email)
            .ok_or_else(|| missing(name))
    }
}

#[async_trait]
impl StatsService for Statistics {
    async fn get_stats(
        &self,
        request: Request<GetStatsRequest>,
    ) -> ApiResult<Response<GetStatsResponse>> {
        let GetStatsRequest { name, reset } = request.into_inner();
        let value = self.read(&name, reset).ok_or_else(|| missing(&name))?;
        Ok(Response::new(GetStatsResponse {
            stat: Some(Stat { name, value }),
        }))
    }

    async fn query_stats(
        &self,
        request: Request<QueryStatsRequest>,
    ) -> ApiResult<Response<QueryStatsResponse>> {
        let QueryStatsRequest { pattern, reset } = request.into_inner();
        let stat = self
            .backend
            .counters()
            .query(&pattern, reset)
            .into_iter()
            .map(|(name, value)| Stat { name, value })
            .collect();
        Ok(Response::new(QueryStatsResponse { stat }))
    }

    async fn get_sys_stats(
        &self,
        _: Request<SysStatsRequest>,
    ) -> ApiResult<Response<SysStatsResponse>> {
        let uptime = u32::try_from(self.started.elapsed().as_secs()).unwrap_or(u32::MAX);
        self.backend.system_stats(uptime).await.map(Response::new)
    }

    async fn get_stats_online(
        &self,
        request: Request<GetStatsRequest>,
    ) -> ApiResult<Response<GetStatsResponse>> {
        let name = request.into_inner().name;
        let value = self.ips(&name).await?.len() as i64;
        Ok(Response::new(GetStatsResponse {
            stat: Some(Stat { name, value }),
        }))
    }

    async fn get_stats_online_ip_list(
        &self,
        request: Request<GetStatsRequest>,
    ) -> ApiResult<Response<GetStatsOnlineIpListResponse>> {
        let name = request.into_inner().name;
        let ips = self.ips(&name).await?.into_iter().collect();
        Ok(Response::new(GetStatsOnlineIpListResponse { name, ips }))
    }

    async fn get_all_online_users(
        &self,
        _: Request<GetAllOnlineUsersRequest>,
    ) -> ApiResult<Response<GetAllOnlineUsersResponse>> {
        // GetAllOnlineUsers returns the full online counter names, unlike GetUsersStats.
        let users = self
            .backend
            .online(None)
            .await?
            .into_iter()
            .filter(|(_, ips)| !ips.is_empty())
            .map(|(email, _)| user_online(&email))
            .collect();
        Ok(Response::new(GetAllOnlineUsersResponse { users }))
    }

    async fn get_users_stats(
        &self,
        request: Request<GetUsersStatsRequest>,
    ) -> ApiResult<Response<GetUsersStatsResponse>> {
        let GetUsersStatsRequest {
            include_traffic,
            reset,
        } = request.into_inner();
        let mut users = Vec::new();
        for (email, ips) in self.backend.online(None).await? {
            if ips.is_empty() {
                continue;
            }
            let traffic = include_traffic.then(|| {
                let read = |dir| {
                    self.read(&user_traffic(&email, dir), reset)
                        .unwrap_or_default()
                };
                TrafficUserStat {
                    uplink: read(Direction::Uplink),
                    downlink: read(Direction::Downlink),
                }
            });
            let ips = ips
                .into_iter()
                .map(|(ip, last_seen)| OnlineIpEntry { ip, last_seen })
                .collect();
            users.push(UserStat {
                email,
                ips,
                traffic,
            });
        }
        Ok(Response::new(GetUsersStatsResponse { users }))
    }
}
