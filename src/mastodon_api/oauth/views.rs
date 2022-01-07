use std::str::FromStr;

use actix_web::{get, post, web, HttpResponse, Scope as ActixScope};
use actix_web_httpauth::extractors::bearer::BearerAuth;
use chrono::{Duration, Utc};
use secp256k1::bitcoin_hashes::sha256;
use secp256k1::{Message, Secp256k1, SecretKey};

use crate::config::Config;
use crate::database::{get_database_client, Pool};
use crate::errors::{HttpError, ValidationError};
use crate::models::oauth::queries::save_oauth_token;
use crate::models::users::queries::{
    get_user_by_name,
    get_user_by_wallet_address,
};
use crate::utils::crypto::verify_password;
use super::auth::get_current_user;
use super::types::{TokenRequest, TokenResponse};
use super::utils::generate_access_token;

const ACCESS_TOKEN_EXPIRES_IN: i64 = 86400 * 7;

/// OAuth 2.0 Password Grant
/// https://oauth.net/2/grant-types/password/
#[post("/token")]
async fn token_view(
    db_pool: web::Data<Pool>,
    request_data: web::Json<TokenRequest>,
) -> Result<HttpResponse, HttpError> {
    let db_client = &**get_database_client(&db_pool).await?;
    let user = match request_data.grant_type.as_str() {
        "password" => {
            let username = request_data.username.as_ref()
                .ok_or(ValidationError("username is required"))?;
            get_user_by_name(db_client, username).await?
        },
        "ethereum" => {
            let wallet_address = request_data.wallet_address.as_ref()
                .ok_or(ValidationError("wallet address is required"))?;
            get_user_by_wallet_address(db_client, wallet_address).await?
        },
        _ => {
            return Err(ValidationError("unsupported grant type").into());
        },
    };
    let password_correct = verify_password(
        &user.password_hash,
        &request_data.password,
    ).map_err(|_| HttpError::InternalError)?;
    if !password_correct {
        // Invalid signature/password
        return Err(ValidationError("incorrect password").into());
    }
    let access_token = generate_access_token();
    let created_at = Utc::now();
    let expires_at = created_at + Duration::seconds(ACCESS_TOKEN_EXPIRES_IN);
    save_oauth_token(
        db_client,
        &user.id,
        &access_token,
        &created_at,
        &expires_at,
    ).await?;
    let token_response = TokenResponse::new(
        access_token,
        created_at.timestamp(),
    );
    Ok(HttpResponse::Ok().json(token_response))
}

#[get("/dao-ticket")]
async fn get_dao_ticket(
    auth: BearerAuth,
    config: web::Data<Config>,
    db_pool: web::Data<Pool>,
) -> Result<HttpResponse, HttpError> {
    let db_client = &mut **get_database_client(&db_pool).await?;
    let current_user = get_current_user(db_client, auth.token()).await?;
    let username = current_user.profile.username;

    let secp = Secp256k1::signing_only();
    let message = Message::from_hashed_data::<sha256::Hash>(&username.as_bytes());
    let config_key = config
        .blockchain_signing_key
        .as_ref()
        .expect("Should setup blockchain signing key");
    let private_key = SecretKey::from_str(&config_key).unwrap();
    let sig = secp.sign(&message, &private_key);
    let result = format!("{:?}", &sig);

    Ok(HttpResponse::Ok().json(result))
}

pub fn oauth_api_scope() -> ActixScope {
    web::scope("/oauth")
        .service(token_view)
        .service(get_dao_ticket)
}


