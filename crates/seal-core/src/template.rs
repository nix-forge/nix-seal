//! Text with placeholders of the form `{{nix-seal:NAME}}`.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::name::SecretName;
use crate::secret::Secret;

/// Largest rendered template in bytes.
pub const MAX_RENDERED: usize = 1024 * 1024;

const OPEN: &str = "{{nix-seal:";
const CLOSE: &str = "}}";

/// A parsed template. Holds public text and names, no values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// Text before the first placeholder.
    head: String,
    /// Each placeholder with the text that follows it.
    parts: Vec<(SecretName, String)>,
}

impl Template {
    /// Find all placeholders. Other text, including other uses of `{{`, stays
    /// as it is.
    ///
    /// # Errors
    /// Refuses a placeholder that is not closed or holds an invalid name.
    pub fn parse(text: &str) -> Result<Self> {
        let mut pieces = text.split(OPEN);
        let head = pieces.next().unwrap_or_default().to_owned();
        let parts = pieces
            .map(|piece| {
                let (name, after) = piece.split_once(CLOSE).ok_or(Error::Placeholder)?;
                let name = SecretName::parse(name).or(Err(Error::Placeholder))?;
                Ok((name, after.to_owned()))
            })
            .collect::<Result<_>>()?;
        Ok(Self { head, parts })
    }

    /// The placeholders in order. A name used twice appears twice.
    pub fn names(&self) -> impl Iterator<Item = &SecretName> {
        self.parts.iter().map(|(name, _)| name)
    }

    /// Replace every placeholder. This is one pass over the parsed text: a value
    /// that contains a placeholder is copied as it is.
    ///
    /// # Errors
    /// Refuses a missing value and a result above [`MAX_RENDERED`].
    pub fn render(&self, values: &BTreeMap<SecretName, Secret>) -> Result<Secret> {
        let mut pieces = vec![self.head.as_bytes()];
        for (name, after) in &self.parts {
            let value = values
                .get(name)
                .ok_or_else(|| Error::MissingValue(name.clone()))?;
            #[expect(
                clippy::disallowed_methods,
                reason = "copies the value into the result"
            )]
            pieces.push(value.expose());
            pieces.push(after.as_bytes());
        }
        if pieces.iter().map(|piece| piece.len()).sum::<usize>() > MAX_RENDERED {
            return Err(Error::TemplateTooLarge);
        }
        // `concat` allocates the final size at once, so no unwiped copy remains.
        Ok(Zeroizing::new(pieces.concat()).into())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{MAX_RENDERED, Template};
    use crate::error::Error;
    use crate::name::SecretName;
    use crate::secret::Secret;

    fn name(text: &str) -> SecretName {
        SecretName::parse(text).unwrap()
    }

    fn values(pairs: &[(&str, &[u8])]) -> BTreeMap<SecretName, Secret> {
        let secret = |value: &[u8]| Secret::new(value.to_vec());
        pairs
            .iter()
            .map(|(key, value)| (name(key), secret(value)))
            .collect()
    }

    #[test]
    fn renders() {
        let values = values(&[("a", b"1"), ("b/c", b"\xff\0"), ("empty", b"")]);
        let cases: [(&str, &[u8]); 10] = [
            ("", b""),
            ("plain", b"plain"),
            ("{{nix-seal:a}}", b"1"),
            ("x{{nix-seal:a}}y\n", b"x1y\n"),
            (
                "{{nix-seal:a}}{{nix-seal:b/c}}{{nix-seal:a}}",
                b"1\xff\x001",
            ),
            ("[{{nix-seal:empty}}]", b"[]"),
            ("{{nix-seal:a}}}}", b"1}}"),
            ("{{{nix-seal:a}}}", b"{1}"),
            (
                "{{other}} {{ nix-seal:a }} {{nix-seal",
                b"{{other}} {{ nix-seal:a }} {{nix-seal",
            ),
            ("\u{e9}{{nix-seal:a}}", b"\xc3\xa91"),
        ];
        for (text, expected) in cases {
            let rendered = Template::parse(text).unwrap().render(&values).unwrap();
            assert!(rendered.matches(expected), "{text}");
        }
    }

    #[test]
    fn a_placeholder_inside_a_value_is_inert() {
        let values = values(&[
            ("a", b"{{nix-seal:b}}"),
            ("b", b"leak"),
            ("open", b"{{nix-seal:"),
        ]);
        let render = |text| Template::parse(text).unwrap().render(&values).unwrap();
        assert!(render("{{nix-seal:a}}").matches(b"{{nix-seal:b}}"));
        assert!(render("{{nix-seal:open}}b}}").matches(b"{{nix-seal:b}}"));
    }

    #[test]
    fn malformed_placeholders_are_refused() {
        let bad = [
            "{{nix-seal:",
            "{{nix-seal:}}",
            "{{nix-seal:a",
            "{{nix-seal:a}",
            "{{nix-seal:a} }",
            "{{nix-seal: a}}",
            "{{nix-seal:A}}",
            "{{nix-seal:../a}}",
            "{{nix-seal:{{nix-seal:a}}}}",
            "{{nix-seal:a}} {{nix-seal:b",
        ];
        for text in bad {
            assert_eq!(Template::parse(text), Err(Error::Placeholder), "{text}");
        }
    }

    #[test]
    fn names_are_listed_in_order() {
        let template = Template::parse("{{nix-seal:b}}{{nix-seal:a}}{{nix-seal:b}}").unwrap();
        assert_eq!(
            template.names().map(SecretName::as_str).collect::<Vec<_>>(),
            ["b", "a", "b"]
        );
    }

    #[test]
    fn missing_values_are_refused() {
        let template = Template::parse("{{nix-seal:a}}").unwrap();
        assert_eq!(
            template.render(&values(&[])).err(),
            Some(Error::MissingValue(name("a")))
        );
    }

    #[test]
    fn size_is_limited() {
        assert_eq!(MAX_RENDERED, 1_048_576);
        let values = values(&[("a", b"1234")]);
        let render = |len| {
            let text = "x".repeat(len) + "{{nix-seal:a}}";
            Template::parse(&text).unwrap().render(&values)
        };
        assert_eq!(render(MAX_RENDERED - 4).unwrap().len(), MAX_RENDERED);
        assert_eq!(
            render(MAX_RENDERED - 3).err(),
            Some(Error::TemplateTooLarge)
        );
    }
}
