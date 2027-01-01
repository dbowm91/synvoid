use eggnet_sign::{Algorithm, Context, PublicKey, Signature, SigningKey, VerificationPolicy};

const PAYLOAD: &[u8] = include_bytes!("rule_feed_canonical.json");
const DOMAIN: &str = "synvoid/waf-rule-feed";
const HEADER: &[u8; 4] = b"SVRF";
const VERSION: u8 = 1;

#[derive(Clone, Copy)]
enum Profile {
    MlDsa65,
    MlDsa87,
}

impl Profile {
    fn algorithm(self) -> Algorithm {
        match self {
            Self::MlDsa65 => Algorithm::MlDsa65,
            Self::MlDsa87 => Algorithm::MlDsa87,
        }
    }

    fn policy(self) -> VerificationPolicy {
        match self {
            Self::MlDsa65 => VerificationPolicy::RequireMlDsa65,
            Self::MlDsa87 => VerificationPolicy::RequireMlDsa87,
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::MlDsa65 => 1,
            Self::MlDsa87 => 2,
        }
    }
}

struct StrictPin {
    profile: Profile,
    key: PublicKey,
}

impl StrictPin {
    fn new(profile: Profile, exact_key: &[u8]) -> Result<Self, &'static str> {
        let key = PublicKey::from_bytes(profile.algorithm(), exact_key)
            .map_err(|_| "invalid pinned key")?;
        Ok(Self { profile, key })
    }

    fn verify(&self, payload: &[u8], envelope: &[u8]) -> Result<(), &'static str> {
        if envelope.len() != 6 + self.profile.algorithm().signature_bytes() {
            return Err("invalid envelope length");
        }
        if &envelope[..4] != HEADER || envelope[4] != VERSION || envelope[5] != self.profile.tag() {
            return Err("unsupported envelope version or algorithm");
        }
        let signature = Signature::from_bytes(self.profile.algorithm(), &envelope[6..])
            .map_err(|_| "invalid signature length")?;
        let context = Context::new(DOMAIN, u32::from(VERSION)).unwrap();
        self.key
            .verify(self.profile.policy(), &context, payload, &signature)
            .map_err(|_| "signature rejected")
    }
}

fn envelope(profile: Profile, signature: &Signature) -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    bytes.extend_from_slice(&[VERSION, profile.tag()]);
    bytes.extend_from_slice(signature.as_bytes());
    bytes
}

fn signature(key: &SigningKey, domain: &str, version: u32, payload: &[u8]) -> Signature {
    key.sign(&Context::new(domain, version).unwrap(), payload)
        .unwrap()
}

#[test]
fn strict_rule_feed_profile_requires_exact_pin_and_signed_context() {
    for profile in [Profile::MlDsa65, Profile::MlDsa87] {
        let key = SigningKey::from_seed(profile.algorithm(), &[42; 32]).unwrap();
        let wrong_key = SigningKey::from_seed(profile.algorithm(), &[43; 32]).unwrap();
        let pin = StrictPin::new(profile, key.public_key().unwrap().as_bytes()).unwrap();
        let wrong_pin =
            StrictPin::new(profile, wrong_key.public_key().unwrap().as_bytes()).unwrap();
        let signed = signature(&key, DOMAIN, u32::from(VERSION), PAYLOAD);
        let valid = envelope(profile, &signed);
        assert_eq!(pin.verify(PAYLOAD, &valid), Ok(()));
        assert!(wrong_pin.verify(PAYLOAD, &valid).is_err());
        assert!(StrictPin::new(profile, &[0; 32]).is_err());

        let mut modified = PAYLOAD.to_vec();
        modified[12] ^= 1;
        assert!(pin.verify(&modified, &valid).is_err());
        let wrong_domain = signature(&key, "synvoid/plugin-manifest", 1, PAYLOAD);
        assert!(pin.verify(PAYLOAD, &envelope(profile, &wrong_domain)).is_err());
        let wrong_version = signature(&key, DOMAIN, 2, PAYLOAD);
        assert!(pin.verify(PAYLOAD, &envelope(profile, &wrong_version)).is_err());

        for index in [0, 4, 5, 6, valid.len() - 1] {
            let mut invalid = valid.clone();
            invalid[index] ^= 1;
            assert!(pin.verify(PAYLOAD, &invalid).is_err());
        }
        assert!(pin.verify(PAYLOAD, &valid[..valid.len() - 1]).is_err());
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(pin.verify(PAYLOAD, &trailing).is_err());
        assert!(pin.verify(PAYLOAD, &[]).is_err());
        assert!(pin.verify(PAYLOAD, &[0; 64]).is_err());
        let oversized = vec![0; eggnet_sign::MAX_MESSAGE_BYTES + 1];
        assert!(pin.verify(&oversized, &valid).is_err());
    }
}

#[test]
fn strict_rule_feed_never_falls_back_to_other_parameter_set() {
    let key65 = SigningKey::from_seed(Algorithm::MlDsa65, &[42; 32]).unwrap();
    let key87 = SigningKey::from_seed(Algorithm::MlDsa87, &[42; 32]).unwrap();
    let pin65 = StrictPin::new(Profile::MlDsa65, key65.public_key().unwrap().as_bytes()).unwrap();
    let pin87 = StrictPin::new(Profile::MlDsa87, key87.public_key().unwrap().as_bytes()).unwrap();
    let sig65 = envelope(Profile::MlDsa65, &signature(&key65, DOMAIN, 1, PAYLOAD));
    let sig87 = envelope(Profile::MlDsa87, &signature(&key87, DOMAIN, 1, PAYLOAD));
    assert!(pin65.verify(PAYLOAD, &sig87).is_err());
    assert!(pin87.verify(PAYLOAD, &sig65).is_err());
    assert!(StrictPin::new(Profile::MlDsa87, key65.public_key().unwrap().as_bytes()).is_err());
}
