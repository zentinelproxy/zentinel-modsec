//! An application that loads a configuration resolves the files it names
//! and takes the directives the parser does not know (`ParserHost`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zentinel_modsec::error::SourceLocation;
use zentinel_modsec::parser::{Directive, Parser, ParserHost};
use zentinel_modsec::{Error, Result};

#[derive(Default)]
struct Files {
    root: PathBuf,
    parsed: Mutex<Vec<(PathBuf, String)>>,
    own: Mutex<Vec<(String, String)>>,
}

impl ParserHost for Files {
    fn parsed_file(&self, path: &Path, contents: &str) {
        self.parsed
            .lock()
            .unwrap()
            .push((path.to_owned(), contents.to_owned()));
    }

    fn includes(&self, file: Option<&Path>, operand: &Path) -> Result<Vec<PathBuf>> {
        Ok(vec![file
            .and_then(Path::parent)
            .unwrap_or(&self.root)
            .join(operand)])
    }

    fn data_file(&self, _: Option<&Path>, operand: &Path) -> Result<PathBuf> {
        Ok(self.root.join("data").join(operand))
    }

    fn unknown_directive(
        &self,
        name: &str,
        argument: &str,
        location: &SourceLocation,
    ) -> Result<()> {
        if name == "SecOwnSetting" {
            self.own
                .lock()
                .unwrap()
                .push((name.to_owned(), argument.to_owned()));
            return Ok(());
        }
        Err(Error::parse(
            format!("unsupported {name}"),
            location.to_string(),
        ))
    }
}

#[test]
fn host_paths_and_errors_follow_nested_includes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("conf")).unwrap();
    std::fs::write(dir.path().join("root.conf"), "Include conf/child.conf").unwrap();
    let child = dir.path().join("conf/child.conf");
    let rule = "SecRule ARGS \"@pmFromFile words\" \"id:1,phase:2,pass\"";
    std::fs::write(&child, rule).unwrap();
    let files = Arc::new(Files {
        root: dir.path().into(),
        ..Files::default()
    });
    let mut parser = Parser::new().with_host(Arc::clone(&files) as Arc<dyn ParserHost>);
    parser.parse("Include root.conf").unwrap();
    let Directive::SecRule(rule_directive) = &parser.directives()[0] else {
        panic!("missing nested rule");
    };
    assert_eq!(
        Path::new(&rule_directive.operator.argument),
        dir.path().join("data/words")
    );
    assert_eq!(rule_directive.location.file.as_ref(), Some(&child));
    assert_eq!(
        *files.parsed.lock().unwrap(),
        [
            (
                dir.path().join("root.conf"),
                "Include conf/child.conf".to_owned()
            ),
            (child.clone(), rule.to_owned()),
        ]
    );

    std::fs::write(&child, "\nSecUnknown value").unwrap();
    let error = parser.parse("Include root.conf").unwrap_err();
    assert!(error
        .to_string()
        .contains(&format!("{}:2:1", child.display())));
    assert_eq!(parser.directives().len(), 3);
}

#[test]
fn the_host_takes_the_directives_that_are_its_own() {
    let files = Arc::new(Files::default());
    let mut parser = Parser::new().with_host(Arc::clone(&files) as Arc<dyn ParserHost>);
    parser
        .parse("SecOwnSetting first second\nSecRuleEngine On\n")
        .unwrap();
    assert_eq!(
        *files.own.lock().unwrap(),
        [("SecOwnSetting".to_owned(), "first second".to_owned())]
    );
    assert!(matches!(parser.directives()[0], Directive::Unknown(_)));
    assert_eq!(parser.directives().len(), 2);

    // Without a host an unknown directive is skipped, as before.
    let mut plain = Parser::new();
    plain.parse("SecOwnSetting first second\n").unwrap();
    assert!(matches!(plain.directives()[0], Directive::Unknown(_)));
}

#[test]
fn directive_only_host_inherits_file_resolution() {
    struct Own;
    impl ParserHost for Own {
        fn unknown_directive(&self, _: &str, _: &str, _: &SourceLocation) -> Result<()> {
            Ok(())
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let child = dir.path().join("child.conf");
    let data = dir.path().join("words.data");
    std::fs::write(&data, "attack").unwrap();
    std::fs::write(
        &child,
        "SecRule ARGS \"@pmFromFile words.data\" \"id:1,phase:2,pass\"",
    )
    .unwrap();
    let root = dir.path().join("root.conf");
    std::fs::write(&root, "SecOwnSetting yes\nInclude child.conf").unwrap();
    for hosted in [false, true] {
        let mut parser = Parser::new();
        if hosted {
            parser = parser.with_host(Arc::new(Own));
        }
        parser.parse_file(&root).unwrap();
        let rule = parser
            .directives()
            .iter()
            .find_map(|d| match d {
                Directive::SecRule(r) => Some(r),
                _ => None,
            })
            .unwrap();
        assert_eq!(Path::new(&rule.operator.argument), data);
    }
    let host = Own;
    assert_eq!(
        host.includes(Some(&root), Path::new("*.conf"))
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        host.data_file(Some(&root), Path::new("absent.data"))
            .unwrap(),
        Path::new("absent.data")
    );
}
