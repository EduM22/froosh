use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};

pub fn hash_password(password: &[u8]) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    let password_hash = Argon2::default()
        .hash_password(password, &salt)?
        .to_string();

    Ok(password_hash)
}

pub fn verify_password(
    password: &[u8],
    password_hash: String,
) -> Result<(), argon2::password_hash::Error> {
    let parsed_hash = PasswordHash::new(&password_hash)?;
    Argon2::default().verify_password(password, &parsed_hash)?;

    Ok(())
}
