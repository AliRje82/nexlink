use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use nexlink_protocol::api::{
    ApiErrorResponse, ApproveDeviceRequest, ApproveDeviceResponse, AuthChallengeRequest,
    AuthChallengeResponse, AuthVerifyRequest, AuthVerifyResponse, CreateRoomRequest,
    CreateRoomResponse, DeviceInfo, HealthResponse, JoinRoomRequest, JoinRoomResponse,
    RegisterDeviceRequest, RegisterDeviceResponse, RevokeDeviceRequest, RevokeDeviceResponse,
    RoomDetailsResponse, TurnCredentialsResponse,
};
use nexlink_security::DeviceIdentity;
use reqwest::{Client, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ApiClientError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("server returned {status}: {code} — {message}")]
    Server {
        status: StatusCode,
        code: String,
        message: String,
    },

    #[error("invalid response encoding: {0}")]
    Encoding(String),
}

/// Typed HTTPS REST client for the NexLink control plane server.
/// Never logs bearer tokens, private keys, or invitation codes.
#[derive(Clone)]
pub struct ApiClient {
    base_url: String,
    http: Client,
    access_token: Option<SecretString>,
}

impl ApiClient {
    pub fn new(base_url: impl Into<String>) -> Result<Self, ApiClientError> {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            http,
            access_token: None,
        })
    }

    pub fn set_access_token(&mut self, token: SecretString) {
        self.access_token = Some(token);
    }

    pub fn access_token_exposed(&self) -> Option<&str> {
        self.access_token.as_ref().map(ExposeSecret::expose_secret)
    }

    pub fn clear_access_token(&mut self) {
        self.access_token = None;
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn auth_header(&self) -> Result<String, ApiClientError> {
        let tok = self
            .access_token
            .as_ref()
            .ok_or_else(|| ApiClientError::Server {
                status: StatusCode::UNAUTHORIZED,
                code: "not_authenticated".to_owned(),
                message: "no active session token".to_owned(),
            })?;
        Ok(format!("Bearer {}", tok.expose_secret()))
    }

    pub async fn health(&self) -> Result<HealthResponse, ApiClientError> {
        let resp = self.http.get(self.url("/health")).send().await?;
        parse_json(resp).await
    }

    pub async fn register_device(
        &self,
        identity: &DeviceIdentity,
    ) -> Result<RegisterDeviceResponse, ApiClientError> {
        self.register_device_with_name(identity, &identity.name)
            .await
    }

    pub async fn register_device_with_name(
        &self,
        identity: &DeviceIdentity,
        display_name: &str,
    ) -> Result<RegisterDeviceResponse, ApiClientError> {
        let req = RegisterDeviceRequest {
            device_id: identity.device_id,
            name: display_name.to_owned(),
            os_info: identity.os_info.clone(),
            public_key_b64: identity.public_key_b64(),
        };
        let resp = self
            .http
            .post(self.url("/api/v1/auth/register"))
            .json(&req)
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn authenticate_device(
        &mut self,
        identity: &DeviceIdentity,
        room_id: Option<Uuid>,
    ) -> Result<AuthVerifyResponse, ApiClientError> {
        let challenge_resp: AuthChallengeResponse = parse_json(
            self.http
                .post(self.url("/api/v1/auth/challenge"))
                .json(&AuthChallengeRequest {
                    device_id: identity.device_id,
                })
                .send()
                .await?,
        )
        .await?;

        let nonce_vec = BASE64
            .decode(&challenge_resp.nonce_b64)
            .map_err(|e| ApiClientError::Encoding(e.to_string()))?;
        let nonce: [u8; 32] = nonce_vec.try_into().map_err(|_| {
            ApiClientError::Encoding("server returned invalid nonce length".to_owned())
        })?;

        let signature_b64 = identity.sign_auth_challenge(challenge_resp.challenge_id, &nonce);

        let verify_resp: AuthVerifyResponse = parse_json(
            self.http
                .post(self.url("/api/v1/auth/verify"))
                .json(&AuthVerifyRequest {
                    device_id: identity.device_id,
                    challenge_id: challenge_resp.challenge_id,
                    signature_b64,
                    room_id,
                })
                .send()
                .await?,
        )
        .await?;

        self.set_access_token(SecretString::from(verify_resp.access_token.clone()));
        Ok(verify_resp)
    }

    pub async fn create_room(
        &self,
        name: Option<String>,
    ) -> Result<CreateRoomResponse, ApiClientError> {
        let auth = self.auth_header()?;
        let resp = self
            .http
            .post(self.url("/api/v1/rooms"))
            .header("Authorization", auth)
            .json(&CreateRoomRequest {
                name,
                ttl_seconds: None,
                invitation_ttl_seconds: None,
            })
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn join_room(
        &self,
        invitation_code: String,
    ) -> Result<JoinRoomResponse, ApiClientError> {
        let auth = self.auth_header()?;
        let resp = self
            .http
            .post(self.url("/api/v1/rooms/join"))
            .header("Authorization", auth)
            .json(&JoinRoomRequest { invitation_code })
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn approve_device(
        &self,
        room_id: Uuid,
        device_id: Uuid,
        approve: bool,
    ) -> Result<ApproveDeviceResponse, ApiClientError> {
        let auth = self.auth_header()?;
        let resp = self
            .http
            .post(self.url("/api/v1/rooms/approve"))
            .header("Authorization", auth)
            .json(&ApproveDeviceRequest {
                room_id,
                device_id,
                approve,
            })
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn get_room(&self, room_id: Uuid) -> Result<RoomDetailsResponse, ApiClientError> {
        let auth = self.auth_header()?;
        let resp = self
            .http
            .get(self.url(&format!("/api/v1/rooms/{room_id}")))
            .header("Authorization", auth)
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn delete_room(&self, room_id: Uuid) -> Result<(), ApiClientError> {
        let auth = self.auth_header()?;
        let resp = self
            .http
            .delete(self.url(&format!("/api/v1/rooms/{room_id}")))
            .header("Authorization", auth)
            .send()
            .await?;
        if resp.status().is_success() {
            return Ok(());
        }
        Err(extract_error(resp).await)
    }

    pub async fn list_devices(&self) -> Result<Vec<DeviceInfo>, ApiClientError> {
        let auth = self.auth_header()?;
        let resp = self
            .http
            .get(self.url("/api/v1/devices"))
            .header("Authorization", auth)
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn revoke_device(
        &self,
        device_id: Uuid,
        room_id: Option<Uuid>,
    ) -> Result<RevokeDeviceResponse, ApiClientError> {
        let auth = self.auth_header()?;
        let resp = self
            .http
            .post(self.url("/api/v1/devices/revoke"))
            .header("Authorization", auth)
            .json(&RevokeDeviceRequest { device_id, room_id })
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn fetch_turn_credentials(&self) -> Result<TurnCredentialsResponse, ApiClientError> {
        let auth = self.auth_header()?;
        let resp = self
            .http
            .get(self.url("/api/v1/turn/credentials"))
            .header("Authorization", auth)
            .send()
            .await?;
        parse_json(resp).await
    }
}

async fn parse_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, ApiClientError> {
    if resp.status().is_success() {
        return Ok(resp.json::<T>().await?);
    }
    Err(extract_error(resp).await)
}

async fn extract_error(resp: reqwest::Response) -> ApiClientError {
    let status = resp.status();
    if let Ok(err) = resp.json::<ApiErrorResponse>().await {
        return ApiClientError::Server {
            status,
            code: err.code,
            message: err.message,
        };
    }
    ApiClientError::Server {
        status,
        code: "http_error".to_owned(),
        message: status
            .canonical_reason()
            .unwrap_or("request failed")
            .to_owned(),
    }
}
