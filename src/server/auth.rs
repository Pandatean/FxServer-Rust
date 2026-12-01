use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::{
    digest::{SHA1_FOR_LEGACY_USE_ONLY, digest},
    signature::{RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY, UnparsedPublicKey},
};
use serde::Deserialize;
use tokio::sync::Mutex;

const KEY_ENDPOINT: &str = "https://lambda.fivem.net/api/ticket/pubkey";
const KEY_AGE: Duration = Duration::from_secs(5 * 60);
const KEY_RETRY: Duration = Duration::from_secs(5);
const MAX_KEY_RESPONSE: usize = 4096;
const MAX_USED_TICKETS: usize = 65_536;
const KEY_ERROR: &str = "public key request failed.";
const INVALID_SIGNATURE: &str = "Ticket authorization failed. Invalid ticket signature.";
const INVALID_EXTENDED_TICKET: &str = "Ticket authorization failed. (2)";
const WRONG_GUID: &str = "Ticket authorization failed. Mismatching GUID.";
const EXPIRED: &str =
    "Ticket authorization failed. Ticket expired. Please check your server's system time.";
const WRONG_GAME: &str = "CitizenFX ticket authorization failed. (3)";
const WRONG_SERVER: &str = "CitizenFX ticket authorization failed. (4)";

pub(super) struct Auth {
    public_key: Mutex<Option<CachedKey>>,
    used_tickets: Mutex<BTreeSet<(u64, u64)>>,
}

pub(super) struct VerifiedIdentity {
    pub(super) guid: u64,
    pub(super) identifiers: Vec<String>,
}

struct CachedKey {
    retry_at: Instant,
    der: Option<Arc<[u8]>>,
}

#[derive(Deserialize)]
struct PublicKeyResponse {
    key: String,
}

#[derive(Deserialize)]
struct Claims {
    gn: String,
    #[serde(default)]
    si: String,
    #[serde(default)]
    tk: Vec<String>,
}

struct Ticket<'a> {
    expiry: u64,
    guid: u64,
    header: &'a [u8],
    signature: &'a [u8],
    extended_header: &'a [u8],
    extended_signature: &'a [u8],
    entitlement: &'a [u8],
    claims: &'a [u8],
}

impl Auth {
    pub(super) fn new() -> Self {
        Self {
            public_key: Mutex::new(None),
            used_tickets: Mutex::new(BTreeSet::new()),
        }
    }

    pub(super) async fn verify(
        &self,
        guid: &str,
        ticket: Option<&str>,
        server_id: &str,
    ) -> Result<VerifiedIdentity, &'static str> {
        let ticket = ticket.ok_or("No authentication ticket was specified.")?;
        if server_id.is_empty() {
            return Err(WRONG_SERVER);
        }
        let data = STANDARD
            .decode(ticket)
            .map_err(|_| "Parsing error while verifying ticket. Invalid Base64 ticket.")?;
        let ticket = Ticket::parse(&data)?;
        let now = unix_time()?;
        if ticket.expiry < now {
            return Err(EXPIRED);
        }
        if guid.parse::<u64>().ok() != Some(ticket.guid) {
            return Err(WRONG_GUID);
        }

        let public_key = self.public_key().await?;
        let identity = ticket.verify(&public_key, server_id)?;

        let mut used_tickets = self.used_tickets.lock().await;
        let now = unix_time()?;
        if ticket.expiry < now {
            return Err(EXPIRED);
        }
        while used_tickets
            .first()
            .is_some_and(|(expiry, _)| *expiry < now)
        {
            used_tickets.pop_first();
        }
        let ticket_id = (ticket.expiry, ticket.guid);
        if used_tickets.contains(&ticket_id) {
            return Err("Ticket authorization failed. Reused ticket.");
        }
        if used_tickets.len() >= MAX_USED_TICKETS {
            return Err("Ticket authorization failed. Too many active tickets.");
        }
        used_tickets.insert(ticket_id);
        Ok(identity)
    }

    async fn public_key(&self) -> Result<Arc<[u8]>, &'static str> {
        let mut cache = self.public_key.lock().await;
        if let Some(key) = cache.as_ref()
            && Instant::now() < key.retry_at
        {
            return key.der.clone().ok_or(KEY_ERROR);
        }

        let der = fetch_public_key().await;
        let retry = if der.is_ok() { KEY_AGE } else { KEY_RETRY };
        *cache = Some(CachedKey {
            retry_at: Instant::now() + retry,
            der: der.as_ref().ok().cloned(),
        });
        der.map_err(|_| KEY_ERROR)
    }
}

async fn fetch_public_key() -> anyhow::Result<Arc<[u8]>> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;
    let mut response = client.get(KEY_ENDPOINT).send().await?.error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(chunk.len() <= MAX_KEY_RESPONSE - body.len());
        body.extend_from_slice(&chunk);
    }
    let response: PublicKeyResponse = serde_json::from_slice(&body)?;
    let der = STANDARD.decode(response.key)?;
    anyhow::ensure!(!der.is_empty());
    Ok(der.into())
}

fn unix_time() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| EXPIRED)
}

impl<'a> Ticket<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, &'static str> {
        let Some((header, data_after_header)) = data.split_at_checked(24) else {
            return Err("Ticket authorization failed. Invalid ticket length.");
        };
        let Some((signature, extension)) = data_after_header.split_at_checked(128) else {
            return Err("Ticket authorization failed. Invalid ticket length.");
        };
        if read_u32(header, 0) != Some(16) {
            return Err("Ticket authorization failed. Invalid ticket length. (2)");
        }
        if read_u32(header, 20) != Some(128) {
            return Err("Ticket authorization failed. Invalid signature length.");
        }
        let guid = u64::from_le_bytes(header[4..12].try_into().unwrap());
        let expiry = u64::from_le_bytes(header[12..20].try_into().unwrap());
        let extension_length = read_u32(extension, 0).ok_or(INVALID_EXTENDED_TICKET)? as usize;
        let (extension_data, extended_signature) = extension[4..]
            .split_at_checked(extension_length)
            .ok_or(INVALID_EXTENDED_TICKET)?;
        if read_u32(extended_signature, 0) != Some(128) || extended_signature.len() != 132 {
            return Err(INVALID_EXTENDED_TICKET);
        }

        let (entitlement, claims) = extension_data.split_at_checked(20).ok_or(WRONG_GAME)?;
        let claims_length = read_u32(claims, 0).ok_or(WRONG_GAME)? as usize;
        let claims = claims[4..].get(..claims_length).ok_or(WRONG_GAME)?;
        Ok(Self {
            expiry,
            guid,
            header: &header[4..20],
            signature,
            extended_header: &data[4..data.len() - 132],
            extended_signature: &extended_signature[4..],
            entitlement,
            claims,
        })
    }

    fn verify(&self, public_key: &[u8], server_id: &str) -> Result<VerifiedIdentity, &'static str> {
        if !valid_signature(public_key, self.header, self.signature) {
            return Err(INVALID_SIGNATURE);
        }
        if !valid_signature(public_key, self.extended_header, self.extended_signature) {
            return Err(INVALID_EXTENDED_TICKET);
        }
        let claims: Claims = serde_json::from_slice(self.claims).map_err(|_| WRONG_GAME)?;
        if claims.gn != "gta5" {
            return Err(WRONG_GAME);
        }
        if claims.si != server_id {
            return Err(WRONG_SERVER);
        }
        let mut license = String::from("license:");
        for byte in self.entitlement {
            use std::fmt::Write as _;
            write!(license, "{byte:02x}").unwrap();
        }
        let mut identifiers = claims.tk;
        identifiers.insert(0, license);
        Ok(VerifiedIdentity {
            guid: self.guid,
            identifiers,
        })
    }
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn valid_signature(key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut message = [2; 21];
    message[1..].copy_from_slice(hash.as_ref());
    UnparsedPublicKey::new(&RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY, key)
        .verify(&message, signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: &str = concat!(
        "MIGJAoGBAPZCHeS4z44oJy/tCkpWxAN+48XMrrslFfW+fXo7FHOZy7Dl00aMSLOd5qrvNVf3Ieyv6r6O60oFNGtU",
        "DGwAtidb7g6rkv3i82iQGDelTIzEVAM7/CoIYkDnm4IW8iE2FJxfyKY2Jo/Tyh3+W6U0qLYYkwA9ctQjaYzP1",
        "PQM8655AgMBAAE="
    );
    const TEST_TICKET: &str = concat!(
        "EAAAACoAAAAAAAAAAPkClQAAAACAAAAAHNuZ1T9do8gjGRVoggml34SOER+NnNUSfXdF6G4ywi73gqplVOXHnzv7",
        "ef2J81tRwzyQl9RgUtxtkMldMj62YT4iGIUJjeppyRZ71J9UvEQe2A3blRoWbpzuLk7kWBvKT72oL4S/vmDMK",
        "HUgCcy5db73TAhIlZwTHdjdnzVlMhpPAAAAAAECAwQFBgcICQoLDA0ODxAREhM3AAAAeyJnbiI6Imd0YTUiLC",
        "JzaSI6InVuaXQtdGVzdC1zZXJ2ZXIiLCJ0ayI6WyJmaXZlbTo0MiJdfYAAAAACCfh3b1TJUPRrXxPt/5+J",
        "kAJzamu6lHgdKFKpraaZFHE4ehJSB7nO0XQPMlbFXvxQIjvji/eqoDxO7ZRf9jDp5vZnXHfh5bk5ZWJrb3",
        "bG4xN7sxF0pF+GUdfgE2KLGNqboDzCC7+eaorTSLrern+FfRTyCR7RZm00DCl3B5trHg=="
    );
    const TEST_SERVER_ID: &str = "unit-test-server";

    #[tokio::test]
    async fn authenticates_the_bound_identity_once() {
        let auth = Auth::new();
        *auth.public_key.lock().await = Some(CachedKey {
            retry_at: Instant::now() + KEY_AGE,
            der: Some(STANDARD.decode(TEST_KEY).unwrap().into()),
        });

        assert_eq!(
            auth.verify("42", None, TEST_SERVER_ID).await.err(),
            Some("No authentication ticket was specified.")
        );
        assert_eq!(
            auth.verify("43", Some(TEST_TICKET), TEST_SERVER_ID)
                .await
                .err(),
            Some(WRONG_GUID)
        );
        assert_eq!(
            auth.verify("42", Some(TEST_TICKET), "different-server")
                .await
                .err(),
            Some(WRONG_SERVER)
        );
        let mut tampered = STANDARD.decode(TEST_TICKET).unwrap();
        tampered[24] ^= 1;
        assert_eq!(
            auth.verify("42", Some(&STANDARD.encode(tampered)), TEST_SERVER_ID)
                .await
                .err(),
            Some(INVALID_SIGNATURE)
        );

        let (first, second) = tokio::join!(
            auth.verify("42", Some(TEST_TICKET), TEST_SERVER_ID),
            auth.verify("42", Some(TEST_TICKET), TEST_SERVER_ID),
        );
        let (accepted, repeated) = if first.is_ok() {
            (first, second)
        } else {
            (second, first)
        };
        let identity = accepted.unwrap();
        assert_eq!(identity.guid, 42);
        assert_eq!(
            identity.identifiers,
            [
                "license:000102030405060708090a0b0c0d0e0f10111213",
                "fivem:42"
            ]
        );
        assert_eq!(
            repeated.err(),
            Some("Ticket authorization failed. Reused ticket.")
        );
    }

    #[tokio::test]
    async fn rejects_expired_truncated_and_modified_extended_tickets() {
        let auth = Auth::new();
        *auth.public_key.lock().await = Some(CachedKey {
            retry_at: Instant::now() + KEY_AGE,
            der: Some(STANDARD.decode(TEST_KEY).unwrap().into()),
        });
        let mut expired = STANDARD.decode(TEST_TICKET).unwrap();
        expired[12..20].fill(0);
        assert_eq!(
            auth.verify("42", Some(&STANDARD.encode(expired)), TEST_SERVER_ID)
                .await
                .err(),
            Some(EXPIRED)
        );

        let mut tampered = STANDARD.decode(TEST_TICKET).unwrap();
        tampered[156] ^= 1;
        assert_eq!(
            auth.verify("42", Some(&STANDARD.encode(&tampered)), TEST_SERVER_ID)
                .await
                .err(),
            Some(INVALID_EXTENDED_TICKET)
        );
        assert_eq!(
            auth.verify(
                "42",
                Some(&STANDARD.encode(&tampered[..tampered.len() - 1])),
                TEST_SERVER_ID
            )
            .await
            .err(),
            Some(INVALID_EXTENDED_TICKET)
        );
    }

    #[tokio::test]
    #[ignore = "requires network access to the Cfx.re public key endpoint"]
    async fn fetches_live_cfx_public_key() {
        let key = fetch_public_key().await.unwrap();
        assert_eq!(key[0], 0x30);
    }
}
