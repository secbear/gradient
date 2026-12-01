/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use anyhow::{Context, ensure};
use gradient_types::UserId;
use serde::Deserialize;
use ssh_key::{Certificate, Fingerprint, HashAlg, PublicKey, certificate::CertType};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    authorities: Vec<AuthorityConfig>,
    #[serde(default)]
    revoked_key_fingerprints: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityConfig {
    public_key: String,
    bindings: Vec<Binding>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    principals: Vec<String>,
    user_id: UserId,
}

pub(crate) struct CertificateAuthorities {
    authorities: BTreeMap<Fingerprint, BTreeMap<String, UserId>>,
    revoked_keys: BTreeSet<Fingerprint>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertificateIdentity {
    pub authority: Fingerprint,
    pub key: Fingerprint,
    pub principal: String,
    pub user_id: UserId,
}

impl CertificateAuthorities {
    pub async fn load(path: &str) -> anyhow::Result<Self> {
        let contents = tokio::fs::read_to_string(path)
            .await
            .context("read SSH certificate authority policy")?;
        Self::parse(&contents)
    }

    pub fn parse(contents: &str) -> anyhow::Result<Self> {
        let policy: Policy =
            serde_json::from_str(contents).context("parse SSH certificate authority policy")?;
        let mut authorities = BTreeMap::new();
        for authority in policy.authorities {
            let key = PublicKey::from_openssh(&authority.public_key)
                .context("parse SSH user certificate authority key")?;
            let fingerprint = key.fingerprint(HashAlg::Sha256);
            let mut principals = BTreeMap::new();
            for binding in authority.bindings {
                ensure!(
                    !binding.principals.is_empty(),
                    "certificate binding has no principals"
                );
                for principal in binding.principals {
                    ensure!(
                        !principal.is_empty(),
                        "certificate binding has an empty principal"
                    );
                    ensure!(
                        principals.insert(principal, binding.user_id).is_none(),
                        "certificate authority has duplicate principal bindings"
                    );
                }
            }
            ensure!(
                authorities.insert(fingerprint, principals).is_none(),
                "duplicate SSH certificate authority"
            );
        }
        let revoked_keys = policy
            .revoked_key_fingerprints
            .into_iter()
            .map(|value| {
                let fingerprint: Fingerprint =
                    value.parse().context("parse revoked SSH key fingerprint")?;
                ensure!(
                    fingerprint.algorithm() == HashAlg::Sha256,
                    "revoked key fingerprints must use SHA256"
                );
                Ok(fingerprint)
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            authorities,
            revoked_keys,
        })
    }

    pub fn identify(&self, certificate: &Certificate) -> anyhow::Result<CertificateIdentity> {
        ensure!(
            certificate.cert_type() == CertType::User,
            "SSH user certificate required"
        );
        ensure!(
            certificate.critical_options().is_empty(),
            "unsupported SSH certificate critical options"
        );
        ensure!(
            !matches!(
                certificate.public_key().algorithm(),
                ssh_key::Algorithm::SkEd25519 | ssh_key::Algorithm::SkEcdsaSha2NistP256
            ),
            "FIDO SSH certificates are unsupported until user-presence flags are enforced"
        );
        ensure!(
            !matches!(
                certificate.signature().algorithm(),
                ssh_key::Algorithm::Rsa { hash: None }
            ),
            "RSA-SHA1 SSH certificate authority signatures are unsupported"
        );
        let authority = certificate.signature_key().fingerprint(HashAlg::Sha256);
        let principals = self
            .authorities
            .get(&authority)
            .context("SSH certificate authority is not trusted")?;
        certificate
            .validate([&authority])
            .context("invalid SSH certificate")?;
        let key = certificate.public_key().fingerprint(HashAlg::Sha256);
        ensure!(
            !self.revoked_keys.contains(&key) && !self.revoked_keys.contains(&authority),
            "SSH certificate key is revoked"
        );
        ensure!(
            certificate.valid_before() == u64::MAX || certificate.valid_before_time().is_some(),
            "SSH certificate expiry is not representable"
        );
        let mut matches = principals
            .iter()
            .filter(|(principal, _)| certificate.valid_principals().contains(principal));
        let (principal, user_id) = matches
            .next()
            .context("SSH certificate has no authorized principal")?;
        ensure!(
            matches.all(|(_, other)| other == user_id),
            "ambiguous SSH certificate identity"
        );
        Ok(CertificateIdentity {
            authority,
            key,
            principal: principal.clone(),
            user_id: *user_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::{Algorithm, PrivateKey, certificate::Builder};

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHfwJ61+Nu5yJhfB3PfAyywWMtpJcwybHAVPzGWnPQ6v test";

    #[test]
    fn certificate_policy_checks_signed_identity_constraints_and_revocation() {
        let mut rng = rand::rng();
        let issuer = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let other_issuer = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let leaf = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let user = UserId::now_v7();
        let other_user = UserId::now_v7();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let policy = |second_user: UserId, revoked: &[String]| {
            CertificateAuthorities::parse(&format!(
                r#"{{"authorities":[{{"public_key":{key},"bindings":[{{"principals":["builder"],"user_id":{user}}},{{"principals":["other"],"user_id":{second}}}]}}],"revoked_key_fingerprints":{revoked}}}"#,
                key = serde_json::to_string(&issuer.public_key().to_openssh().unwrap()).unwrap(),
                user = serde_json::to_string(&user).unwrap(),
                second = serde_json::to_string(&second_user).unwrap(),
                revoked = serde_json::to_string(revoked).unwrap(),
            )).unwrap()
        };
        let trusted = policy(user, &[]);
        for (name, signer, kind, principals, after, before, critical, accepted) in [
            (
                "valid",
                &issuer,
                CertType::User,
                &["builder"][..],
                now - 60,
                now + 300,
                false,
                true,
            ),
            (
                "no principals",
                &issuer,
                CertType::User,
                &[][..],
                now - 60,
                now + 300,
                false,
                false,
            ),
            (
                "unmapped principal",
                &issuer,
                CertType::User,
                &["unmapped"][..],
                now - 60,
                now + 300,
                false,
                false,
            ),
            (
                "untrusted issuer",
                &other_issuer,
                CertType::User,
                &["builder"][..],
                now - 60,
                now + 300,
                false,
                false,
            ),
            (
                "host certificate",
                &issuer,
                CertType::Host,
                &["builder"][..],
                now - 60,
                now + 300,
                false,
                false,
            ),
            (
                "not valid yet",
                &issuer,
                CertType::User,
                &["builder"][..],
                now + 60,
                now + 300,
                false,
                false,
            ),
            (
                "expired",
                &issuer,
                CertType::User,
                &["builder"][..],
                now - 300,
                now - 60,
                false,
                false,
            ),
            (
                "critical option",
                &issuer,
                CertType::User,
                &["builder"][..],
                now - 60,
                now + 300,
                true,
                false,
            ),
            (
                "two principals same account",
                &issuer,
                CertType::User,
                &["builder", "other"][..],
                now - 60,
                now + 300,
                false,
                true,
            ),
        ] {
            let mut builder = Builder::new_with_random_nonce(
                &mut rng,
                leaf.public_key().key_data().clone(),
                after,
                before,
            )
            .unwrap();
            builder.cert_type(kind).unwrap();
            if principals.is_empty() {
                builder.all_principals_valid().unwrap();
            }
            for principal in principals {
                builder.valid_principal(*principal).unwrap();
            }
            if critical {
                builder.critical_option("force-command", "true").unwrap();
            }
            let certificate = builder.sign(signer).unwrap();
            assert_eq!(trusted.identify(&certificate).is_ok(), accepted, "{name}");
            if accepted {
                assert_eq!(trusted.identify(&certificate).unwrap().user_id, user);
                for key in [certificate.public_key(), certificate.signature_key()] {
                    let revoked = policy(user, &[key.fingerprint(HashAlg::Sha256).to_string()]);
                    assert!(revoked.identify(&certificate).is_err(), "{name}");
                }
            }
            if principals.len() == 2 {
                assert!(policy(other_user, &[]).identify(&certificate).is_err());
            }
        }
        let ecdsa = PrivateKey::random(
            &mut rng,
            Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let ssh_key::public::EcdsaPublicKey::NistP256(point) =
            ecdsa.public_key().key_data().ecdsa().unwrap()
        else {
            panic!("expected P-256 key")
        };
        for key in [
            ssh_key::public::KeyData::from(ssh_key::public::SkEd25519::from(
                *leaf.public_key().key_data().ed25519().unwrap(),
            )),
            ssh_key::public::KeyData::from(ssh_key::public::SkEcdsaSha2NistP256::from(*point)),
        ] {
            let mut builder =
                Builder::new_with_random_nonce(&mut rng, key, now - 60, now + 300).unwrap();
            builder.valid_principal("builder").unwrap();
            let certificate = builder.sign(&issuer).unwrap();
            assert!(
                trusted
                    .identify(&certificate)
                    .unwrap_err()
                    .to_string()
                    .contains("FIDO")
            );
        }
    }

    #[test]
    fn invalid_policies_are_rejected_without_discarding_fields_or_bindings() {
        let authority = |bindings: &str| {
            format!(
                r#"{{"public_key":{key},"bindings":{bindings}}}"#,
                key = serde_json::to_string(KEY).unwrap(),
            )
        };
        let valid = authority(
            r#"[{"principals":["builder"],"user_id":"00000000-0000-0000-0000-000000000002"}]"#,
        );
        let cases = [
            (
                "unknown field",
                format!(r#"{{"authorities":[{valid}],"unknown":true}}"#),
            ),
            (
                "duplicate authority",
                format!(r#"{{"authorities":[{valid},{valid}]}}"#),
            ),
            (
                "duplicate principal",
                format!(
                    r#"{{"authorities":[{}]}}"#,
                    authority(
                        r#"[{"principals":["builder","builder"],"user_id":"00000000-0000-0000-0000-000000000002"}]"#
                    )
                ),
            ),
            (
                "invalid user ID",
                format!(
                    r#"{{"authorities":[{}]}}"#,
                    authority(r#"[{"principals":["builder"],"user_id":""}]"#)
                ),
            ),
            (
                "empty principals",
                format!(
                    r#"{{"authorities":[{}]}}"#,
                    authority(
                        r#"[{"principals":[],"user_id":"00000000-0000-0000-0000-000000000002"}]"#
                    )
                ),
            ),
            (
                "empty principal",
                format!(
                    r#"{{"authorities":[{}]}}"#,
                    authority(
                        r#"[{"principals":[""],"user_id":"00000000-0000-0000-0000-000000000002"}]"#
                    )
                ),
            ),
            (
                "invalid revoked key",
                format!(
                    r#"{{"authorities":[{valid}],"revoked_key_fingerprints":["not-a-fingerprint"]}}"#
                ),
            ),
        ];
        assert!(CertificateAuthorities::parse(&format!(r#"{{"authorities":[{valid}]}}"#)).is_ok());
        assert!(CertificateAuthorities::parse(r#"{"authorities":[]}"#).is_ok());
        for (name, policy) in cases {
            assert!(CertificateAuthorities::parse(&policy).is_err(), "{name}");
        }
    }
}
