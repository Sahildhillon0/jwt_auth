use actix_identity::Identity;
use std::time::{SystemTime, UNIX_EPOCH};

use actix_web::{
    App, Error, HttpMessage, HttpRequest, HttpResponse, HttpServer, Responder,
    body::BoxBody,
    dev::{ServiceRequest, ServiceResponse},
    middleware::{Next, from_fn},
    web::{self, Data},
};
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, prelude::FromRow};

static SECRET: &str = "NIGGER_KEY";

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let conn = db().await;
    HttpServer::new(move || {
        App::new()
            .app_data(Data::new(conn.clone()))
            // public routes directly
            .route("/", web::get().to(index))
            .route("/login", web::post().to(login))
            .route("/register", web::post().to(register))
            .route("/logout", web::get().to(logout))
            // protected scope
            .service(
                web::scope("/api")
                    .wrap(from_fn(auth))
                    .route("/protected", web::get().to(protected)),
            )
    })
    .bind("127.0.0.1:3000")?
    .run()
    .await
}

async fn db() -> PgPool {
    sqlx::postgres::PgPool::connect("postgres://faith:password@localhost:5432/auth")
        .await
        .unwrap()
}

async fn register(pool: web::Data<PgPool>, user_request: web::Json<UserReq>) -> impl Responder {
    let hashed = hash_password(&user_request.password);

    let result = sqlx::query("INSERT INTO users (username, password) VALUES ($1, $2)")
        .bind(&user_request.username)
        .bind(&hashed)
        .execute(pool.get_ref())
        .await;

    match result {
        Ok(_) => HttpResponse::Ok().body("User registered successfully"),

        Err(sqlx::Error::Database(db_err)) => {
            // Handle UNIQUE constraint violation
            if db_err.message().contains("UNIQUE") {
                HttpResponse::BadRequest().body("User with this username already exists")
            } else {
                HttpResponse::InternalServerError().body("Database error")
            }
        }

        Err(_) => HttpResponse::InternalServerError().body("Something went wrong"),
    }
}

async fn login(pool: web::Data<PgPool>, user_request: web::Json<UserReq>) -> impl Responder {
    if user_request.username.trim() == "" || user_request.password.trim() == "" {
        HttpResponse::Ok().body("username and password must not be empty")
    } else {
        let rows: Vec<UserSql> = sqlx::query_as("SELECT * FROM users WHERE username = $1")
            .bind(&user_request.username)
            .fetch_all(pool.get_ref())
            .await
            .unwrap();
        if rows.len() == 0 {
            HttpResponse::NotFound().body("User not found!")
        } else {
            match verify_password(user_request.password.clone(), rows[0].password.clone()) {
                Ok(_) => {
                    let token = generate_token(rows[0].username.clone());
                    HttpResponse::Ok().json(serde_json::json!({
                        "message": "login successfully!",
                        "token": token
                    }))
                }
                Err(_) => HttpResponse::Unauthorized().body("Password is incorrect"),
            }
        }
    }
}

async fn auth(req: ServiceRequest, next: Next<BoxBody>) -> Result<ServiceResponse<BoxBody>, Error> {
    println!("Auth middleware hit");

    if let Some(header_value) = req.headers().get("Authorization") {
        if let Ok(header_str) = header_value.to_str() {
            if let Some(token) = header_str.strip_prefix("Bearer ") {
                if let Ok(sub) = verify_token(token) {
                    req.extensions_mut().insert(sub);
                    return next.call(req).await;
                }
            }
        }
    }

    Ok(req.into_response(HttpResponse::Unauthorized().finish()))
}

async fn protected(req: HttpRequest) -> impl Responder {
    if let Some(user) = req.extensions().get::<String>() {
        let msg = format!("hello {}, Welcome", user);
        HttpResponse::Ok().body(msg)
    } else {
        HttpResponse::Unauthorized().body("No user!")
    }
}

async fn logout(id: Option<Identity>) -> impl Responder {
    if let Some(id) = id {
        id.logout();
        HttpResponse::Ok().body("logout successfully!")
    } else {
        HttpResponse::BadRequest().body("logout failed!")
    }
}

async fn index() -> impl Responder {
    HttpResponse::Ok().body("Hello World")
}

#[derive(Deserialize)]
struct UserReq {
    username: String,
    password: String,
}

#[derive(FromRow)]
struct UserSql {
    username: String,
    password: String,
}

fn hash_password(password: &String) -> String {
    let argon2 = Argon2::default();
    let salt = SaltString::generate(&mut OsRng);
    argon2
        .hash_password(password.as_bytes(), &salt)
        .unwrap()
        .to_string()
}

fn verify_password(
    password: String,
    hpassword: String,
) -> Result<(), argon2::password_hash::Error> {
    let argon2 = Argon2::default();

    let parsed_hash = PasswordHash::new(&hpassword)?;

    argon2.verify_password(password.as_bytes(), &parsed_hash)
}

#[derive(Deserialize, Serialize)]
struct Claims {
    exp: usize,
    sub: String,
}

fn generate_token(username: String) -> String {
    let claims = Claims {
        exp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize
            + 60 * 60 * 24,
        sub: username,
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(SECRET.as_bytes()),
    )
    .unwrap()
}

fn verify_token(token: &str) -> Result<String, String> {
    match decode(
        token,
        &DecodingKey::from_secret(SECRET.as_bytes()),
        &Validation::default(),
    ) {
        Ok(tokendata) => {
            let claims: Claims = tokendata.claims;
            Ok(claims.sub)
        }
        Err(e) => Err(e.to_string()),
    }
}
