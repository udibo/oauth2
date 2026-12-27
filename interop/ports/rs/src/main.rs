use std::borrow::Cow;
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::models::{Client, User};
#[derive(Clone, Debug)] pub struct ApiClient { pub id: String }
impl Client for ApiClient { fn id(&self) -> &str { &self.id } }
#[derive(Clone, Debug)] pub struct ApiUser { pub id: String }
impl User for ApiUser { fn id(&self) -> Cow<'_, str> { Cow::Borrowed(&self.id) } }
#[derive(Clone, Debug)] pub struct Api;
impl OAuth2Types for Api { type Client = ApiClient; type User = ApiUser; }
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::IntrospectionResponse;
use udibo_oauth2::resource::{IntrospectionMapper, IntrospectionTokenReader};
use udibo_oauth2::services::async_trait;
use udibo_oauth2::transport::ReqwestHttpClient;
use url::Url;

struct Introspected;

#[async_trait]
impl IntrospectionMapper<Api> for Introspected {
    async fn client(&self, response: &IntrospectionResponse) -> Result<ApiClient, ServiceError> {
        Ok(ApiClient { id: response.client_id.clone().unwrap_or_default() })
    }

    async fn user(
        &self,
        response: &IntrospectionResponse,
    ) -> Result<Option<ApiUser>, ServiceError> {
        Ok(response.sub.clone().map(|id| ApiUser { id }))
    }
}

use std::sync::Arc;
use udibo_oauth2::client::*;
use udibo_oauth2::services::TokenReader;
fn ask(url:&str)->String{
 println!("{url}");let mut line=String::new();std::io::stdin().read_line(&mut line).unwrap();line.trim().to_string()
}
type E=Box<dyn std::error::Error>;
async fn login(c:&DirectClient,n:&str)->Result<String,E>{
 let mut opt=LoginOptions::new();
 if n=="op"{opt=opt.with_prompt("consent");}
 let u=c.login(opt).await?;
 let cb=Url::parse(&ask(&u.url))?;
 let result=c.handle_authorization_callback(cb.query().unwrap(),&VerifyIssuerOptions::new()).await?;
 let id=result.tokens.id_token.unwrap();
 let claims=c.verify_id_token(id.expose_secret()).await?;
 assert_eq!(claims["sub"],c.get_user_info().await?["sub"]);
 eprintln!("login userinfo OK");
 Ok(id.expose_secret().split('.').next().unwrap().to_owned())
}
#[tokio::main]
async fn main()->Result<(),E>{
 let args:Vec<_>=std::env::args().collect();let n=&args[1];
 let http=ReqwestHttpClient::builder().allow_private_network(true).build()?;
 let rt=Arc::new(MemoryRefreshTokenStorage::new());
 let c=DirectClient::new(DirectClientOptions::new("lab",Arc::new(http.clone()))
 .with_client_secret("lab-secret").with_issuer(args[2].clone()).with_allow_insecure_endpoints(true)
 .with_redirect_uri("http://127.0.0.1:9100/cb")
 .with_scope(args[3].clone())
 .with_auth_request_storage(Arc::new(MemoryAuthRequestStorage::new())).with_refresh_token_storage(rt.clone()))?;
 let m=c.discover().await?;
 let kid=login(&c,n).await?;
 for _ in 0..2{let a=rt.get().await?.unwrap();c.refresh().await?;assert!(rt.get().await?.unwrap().expose_secret()!=a.expose_secret());}
 eprintln!("refresh OK");
 let reader:IntrospectionTokenReader<Api,_,_>=IntrospectionTokenReader::new(Url::parse(m.introspection_endpoint.as_deref().unwrap_or("http://127.0.0.1:4445/admin/oauth2/introspect"))?,"lab","lab-secret",Introspected,http);
 assert!(reader.get_token(c.get_access_token().await?.expose_secret()).await?.is_some());
 assert!(reader.get_token("invalid").await?.is_none());eprintln!("API OK");
 assert_eq!(ask(&format!("api {} {}",n,c.get_access_token().await?.expose_secret())),"ok");
 let end=c.logout(&LogoutOptions::new().with_return_to("http://127.0.0.1:9100/done")).await?;
 assert!(ask(&end.url.unwrap()).ends_with("/done"));eprintln!("logout OK");
 if args[4]=="switch"{assert!(rt.get().await?.is_none());return Ok(());}
 ask(&format!("rotate {n}"));assert!(kid!=login(&c,n).await?);eprintln!("keys OK");Ok(())
}
