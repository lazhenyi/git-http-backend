use crate::GitConfig;
use actix_web::web;

pub(crate) mod body;
pub(crate) mod dispatch;
pub mod error;
pub mod handler;
pub(crate) mod lfs_http;
pub mod path;
pub(crate) mod pktline;
pub(crate) mod process;
pub mod route;
pub(crate) mod smart_http;
pub(crate) mod static_files;

/// Register the unified git HTTP resource.
pub fn router<T>(cfg: &mut web::ServiceConfig)
where
    T: GitConfig + 'static,
{
    cfg.service(web::resource("/{namespace}/{repo}/{tail:.*}").to(dispatch::git_http::<T>));
}
