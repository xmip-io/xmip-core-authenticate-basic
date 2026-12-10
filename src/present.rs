//! The outward side: HTTP Basic presented to the far side (ADR-0019 clause
//! 3, amendment 2026-12-04), in this module, which checks it inward.
//!
//! `Basic <base64(user-id:password)>` (RFC 7617 section 2), the user the
//! identity's value names and the password its secret holds, each UTF-8.
//! A user-id holding a colon would move where the password starts, and a
//! control character in either would end the header it rides in, so
//! either is refused before anything is written, without saying the
//! password.

use authenticate::AuthenticateError;
use authenticate::present::{Channel, Exchange, Form, Frame, Identity, Once, Presenter, Said};
use authenticate::zeroed::{self, Zeroizing};
use xcore::{Mechanism, SecretKind};

/// HTTP's `Authorization: Basic`.
pub const AUTHORIZATION: Form = Form::new(Frame::Authorization, "Basic");

/// The user and password a Party's `basic` identity holds, presented.
#[derive(Clone, Copy, Debug, Default)]
pub struct BasicPresenter;

impl Presenter for BasicPresenter {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn forms(&self) -> &'static [Form] {
        &[AUTHORIZATION]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != AUTHORIZATION {
            return Err(authenticate::present::unpresented(&self.mechanism(), form));
        }
        let password = identity.held(SecretKind::Password, "basic")?;
        let user = identity.value;
        if user.contains(':') || user.chars().any(char::is_control) {
            return Err(AuthenticateError::new(format!(
                "the user '{}' holds a colon or a control character, which Basic \
                 cannot carry (RFC 7617 section 2)",
                user.escape_default()
            )));
        }
        if password.chars().any(char::is_control) {
            return Err(AuthenticateError::new(format!(
                "the password of the secret '{}' holds a control character, which \
                 Basic cannot carry (RFC 7617 section 2), and is not sent",
                identity.secret.name()
            )));
        }
        // Each copy of the password is zeroed as it goes (`authenticate::zeroed`).
        let pair = zeroed::joined(&[user, password]);
        let credential = Zeroizing::new(codec::base64::encode(pair.as_bytes()));
        Ok(Once::saying(Said::credential("Basic", &credential)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use xcore::{Secret, SecretName};

    fn password(value: &str) -> Secret {
        let name =
            SecretName::new("party-x.login").expect("party-x.login should be a secret's name");
        Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
            .expect("the password should be a password secret")
    }

    #[test]
    fn the_user_and_password_go_out_as_rfc_7617_writes_them() {
        let held = password("open sesame");
        let said = BasicPresenter
            .said(
                Identity::new("Aladdin", &held),
                AUTHORIZATION,
                &Channel::protected(),
            )
            .expect("the user and password should be said");
        assert_eq!(
            said.text().expect("what Basic says should be text"),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
            "RFC 7617 section 2's own example"
        );
        assert!(!format!("{said:?}").contains("QWxh"));
    }

    #[test]
    fn a_user_or_password_basic_cannot_carry_is_refused_and_the_password_never_said() {
        let held = password("drawn-1");
        for user in ["party:x", "party\r\nX-Forged: 1"] {
            assert_matches!(
                BasicPresenter.said(
                    Identity::new(user, &held),
                    AUTHORIZATION,
                    &Channel::protected()
                ),
                Err(_),
                "{user}"
            );
        }
        let broken = password("drawn-2\r\nX-Forged: 1");
        let refused = BasicPresenter
            .said(
                Identity::new("party-x", &broken),
                AUTHORIZATION,
                &Channel::protected(),
            )
            .expect_err("a password holding a control character should be refused");
        assert!(refused.message.contains("party-x.login"), "{refused}");
        assert!(!refused.message.contains("drawn-2"), "{refused}");

        let sasl = Form::new(Frame::Sasl, "PLAIN");
        let other = BasicPresenter
            .present(Identity::new("party-x", &held), sasl, &Channel::protected())
            .err()
            .expect("a SASL form should be refused");
        assert!(other.message.contains("is not presented in"), "{other}");
    }
}
