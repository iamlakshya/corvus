//! Bounded-depth RFC 5228 Sieve lexer and recursive-descent parser.

use crate::sieve_eval::{
    AddressPart, MAX_SIEVE_AST_DEPTH, MAX_SIEVE_SCRIPT_BYTES, MAX_SIEVE_TOKENS, MatchType,
    SieveCommand, SieveError, SieveProgram, SieveTest,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    Tag(String),
    StringLit(String),
    Number(u64),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
}

#[derive(Debug, Clone)]
struct Token {
    pos: usize,
    kind: TokenKind,
}

/// Parses and validates an RFC 5228 Sieve subset script with bounded depth and token limits.
pub fn parse_sieve(script: &str) -> Result<SieveProgram, SieveError> {
    if script.len() > MAX_SIEVE_SCRIPT_BYTES {
        return Err(SieveError::ScriptTooLarge {
            max: MAX_SIEVE_SCRIPT_BYTES,
        });
    }
    if let Some(pos) = script.as_bytes().iter().position(|&b| b == 0) {
        return Err(SieveError::Syntax {
            pos,
            detail: "Sieve script contains forbidden NUL byte".to_owned(),
        });
    }
    let tokens = tokenize(script)?;
    let mut parser = Parser { tokens, pos: 0 };
    parser.parse_program()
}

fn tokenize(input: &str) -> Result<Vec<Token>, SieveError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        if tokens.len() >= MAX_SIEVE_TOKENS {
            return Err(SieveError::TooManyTokens {
                max: MAX_SIEVE_TOKENS,
            });
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(SieveError::Syntax {
                    pos: start,
                    detail: "unterminated block comment".to_owned(),
                });
            }
            continue;
        }

        let pos = i;
        match b {
            b'{' => {
                tokens.push(Token {
                    pos,
                    kind: TokenKind::LBrace,
                });
                i += 1;
            }
            b'}' => {
                tokens.push(Token {
                    pos,
                    kind: TokenKind::RBrace,
                });
                i += 1;
            }
            b'(' => {
                tokens.push(Token {
                    pos,
                    kind: TokenKind::LParen,
                });
                i += 1;
            }
            b')' => {
                tokens.push(Token {
                    pos,
                    kind: TokenKind::RParen,
                });
                i += 1;
            }
            b'[' => {
                tokens.push(Token {
                    pos,
                    kind: TokenKind::LBracket,
                });
                i += 1;
            }
            b']' => {
                tokens.push(Token {
                    pos,
                    kind: TokenKind::RBracket,
                });
                i += 1;
            }
            b',' => {
                tokens.push(Token {
                    pos,
                    kind: TokenKind::Comma,
                });
                i += 1;
            }
            b';' => {
                tokens.push(Token {
                    pos,
                    kind: TokenKind::Semicolon,
                });
                i += 1;
            }
            b'"' => {
                let (s, next) = lex_quoted_string(input, i)?;
                tokens.push(Token {
                    pos,
                    kind: TokenKind::StringLit(s),
                });
                i = next;
            }
            b':' => {
                i += 1;
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if i == start {
                    return Err(SieveError::Syntax {
                        pos,
                        detail: "empty tag after ':'".to_owned(),
                    });
                }
                tokens.push(Token {
                    pos,
                    kind: TokenKind::Tag(input[start..i].to_ascii_lowercase()),
                });
            }
            b'0'..=b'9' => {
                let (num, next) = lex_number(input, i)?;
                tokens.push(Token {
                    pos,
                    kind: TokenKind::Number(num),
                });
                i = next;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &input[start..i];
                if word.eq_ignore_ascii_case("text") && i < bytes.len() && bytes[i] == b':' {
                    let (ml, next) = lex_multiline_text(input, i + 1)?;
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::StringLit(ml),
                    });
                    i = next;
                } else {
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::Ident(word.to_ascii_lowercase()),
                    });
                }
            }
            other => {
                return Err(SieveError::Syntax {
                    pos,
                    detail: format!("unexpected character '{}'", other as char),
                });
            }
        }
    }

    Ok(tokens)
}

fn lex_quoted_string(input: &str, start: usize) -> Result<(String, usize), SieveError> {
    let mut out = String::new();
    let mut chars = input[start + 1..].char_indices();
    while let Some((offset, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, start + 1 + offset + 1)),
            '\\' => {
                let Some((_, escaped)) = chars.next() else {
                    return Err(SieveError::Syntax {
                        pos: start,
                        detail: "unterminated escape in quoted string".to_owned(),
                    });
                };
                out.push(escaped);
            }
            other => out.push(other),
        }
    }
    Err(SieveError::Syntax {
        pos: start,
        detail: "unterminated quoted string".to_owned(),
    })
}

fn lex_number(input: &str, start: usize) -> Result<(u64, usize), SieveError> {
    let bytes = input.as_bytes();
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let base: u64 = input[start..i].parse().map_err(|_| SieveError::Syntax {
        pos: start,
        detail: "integer overflow in number literal".to_owned(),
    })?;
    let mult = if i < bytes.len() {
        match bytes[i] {
            b'K' | b'k' => {
                i += 1;
                1024u64
            }
            b'M' | b'm' => {
                i += 1;
                1024u64 * 1024
            }
            b'G' | b'g' => {
                i += 1;
                1024u64 * 1024 * 1024
            }
            _ => 1,
        }
    } else {
        1
    };
    let val = base.checked_mul(mult).ok_or_else(|| SieveError::Syntax {
        pos: start,
        detail: "quantified size overflow".to_owned(),
    })?;
    Ok((val, i))
}

fn lex_multiline_text(input: &str, after_colon: usize) -> Result<(String, usize), SieveError> {
    let rest = &input[after_colon..];
    let Some(nl_offset) = rest.find('\n') else {
        return Err(SieveError::Syntax {
            pos: after_colon,
            detail: "multiline text: missing newline".to_owned(),
        });
    };
    // RFC 5228 §2.4.2: only optional SP/HTAB and optional `# comment` may follow `text:` before CRLF/LF.
    let header_tail = rest[..nl_offset].trim_end_matches('\r');
    let trimmed_tail = header_tail.trim_start_matches([' ', '\t']);
    if !trimmed_tail.is_empty() && !trimmed_tail.starts_with('#') {
        return Err(SieveError::Syntax {
            pos: after_colon,
            detail: "unexpected trailing tokens after 'text:' before newline".to_owned(),
        });
    }
    let mut cursor = after_colon + nl_offset + 1;
    let mut out = String::new();
    while cursor < input.len() {
        let line_end = input[cursor..]
            .find('\n')
            .map_or(input.len(), |off| cursor + off);
        let raw_line = input[cursor..line_end].trim_end_matches('\r');
        cursor = if line_end < input.len() {
            line_end + 1
        } else {
            input.len()
        };
        if raw_line == "." {
            return Ok((out, cursor));
        }
        // RFC 5228 §2.4.2 dot-unstuffing removes exactly ONE leading dot from lines starting with ".."
        let unstuffed = if raw_line.starts_with("..") {
            &raw_line[1..]
        } else {
            raw_line
        };
        out.push_str(unstuffed);
        out.push('\n');
    }
    Err(SieveError::Syntax {
        pos: after_colon,
        detail: "unterminated multiline text: literal (missing '.')".to_owned(),
    })
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn current_pos(&self) -> usize {
        self.peek().map_or(0, |t| t.pos)
    }

    fn expect_semicolon(&mut self) -> Result<(), SieveError> {
        match self.next() {
            Some(Token {
                kind: TokenKind::Semicolon,
                ..
            }) => Ok(()),
            other => Err(SieveError::Syntax {
                pos: other.map_or(self.current_pos(), |t| t.pos),
                detail: "expected ';'".to_owned(),
            }),
        }
    }

    fn parse_program(&mut self) -> Result<SieveProgram, SieveError> {
        let mut required_extensions = Vec::new();
        let mut commands = Vec::new();

        while let Some(tok) = self.peek() {
            if matches!(&tok.kind, TokenKind::Ident(w) if w == "require") {
                let _ = self.next();
                let exts = self.parse_string_list()?;
                required_extensions.extend(exts);
                self.expect_semicolon()?;
            } else {
                commands.push(self.parse_command(0)?);
            }
        }
        Ok(SieveProgram {
            required_extensions,
            commands,
        })
    }

    fn parse_block(&mut self, depth: usize) -> Result<Vec<SieveCommand>, SieveError> {
        if depth > MAX_SIEVE_AST_DEPTH {
            return Err(SieveError::MaxDepthExceeded {
                max: MAX_SIEVE_AST_DEPTH,
            });
        }
        match self.next() {
            Some(Token {
                kind: TokenKind::LBrace,
                ..
            }) => {}
            other => {
                return Err(SieveError::Syntax {
                    pos: other.map_or(self.current_pos(), |t| t.pos),
                    detail: "expected '{'".to_owned(),
                });
            }
        }
        let mut cmds = Vec::new();
        while let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::RBrace) {
                let _ = self.next();
                return Ok(cmds);
            }
            cmds.push(self.parse_command(depth + 1)?);
        }
        Err(SieveError::Syntax {
            pos: self.current_pos(),
            detail: "unterminated '{' block".to_owned(),
        })
    }

    fn parse_command(&mut self, depth: usize) -> Result<SieveCommand, SieveError> {
        if depth > MAX_SIEVE_AST_DEPTH {
            return Err(SieveError::MaxDepthExceeded {
                max: MAX_SIEVE_AST_DEPTH,
            });
        }
        let tok = self.next().ok_or_else(|| SieveError::Syntax {
            pos: self.current_pos(),
            detail: "unexpected end of script".to_owned(),
        })?;
        let TokenKind::Ident(cmd) = tok.kind else {
            return Err(SieveError::Syntax {
                pos: tok.pos,
                detail: "expected command identifier".to_owned(),
            });
        };

        match cmd.as_str() {
            "if" => self.parse_if(depth),
            "fileinto" => {
                let mut copy = false;
                while let Some(Token {
                    kind: TokenKind::Tag(t),
                    ..
                }) = self.peek()
                {
                    if t == "copy" {
                        copy = true;
                        let _ = self.next();
                    } else {
                        return Err(SieveError::Syntax {
                            pos: self.current_pos(),
                            detail: format!("unsupported fileinto tag ':{t}'"),
                        });
                    }
                }
                let mailbox = self.parse_single_string()?;
                self.expect_semicolon()?;
                Ok(SieveCommand::FileInto { mailbox, copy })
            }
            "addflag" => {
                let flags = self.parse_string_list()?;
                self.expect_semicolon()?;
                Ok(SieveCommand::AddFlag(flags))
            }
            "setflag" => {
                let flags = self.parse_string_list()?;
                self.expect_semicolon()?;
                Ok(SieveCommand::SetFlag(flags))
            }
            "removeflag" => {
                let flags = self.parse_string_list()?;
                self.expect_semicolon()?;
                Ok(SieveCommand::RemoveFlag(flags))
            }
            "discard" => {
                self.expect_semicolon()?;
                Ok(SieveCommand::Discard)
            }
            "keep" => {
                self.expect_semicolon()?;
                Ok(SieveCommand::Keep)
            }
            "stop" => {
                self.expect_semicolon()?;
                Ok(SieveCommand::Stop)
            }
            other => Err(SieveError::Syntax {
                pos: tok.pos,
                detail: format!("unsupported Sieve command '{other}'"),
            }),
        }
    }

    fn parse_if(&mut self, depth: usize) -> Result<SieveCommand, SieveError> {
        let mut branches = Vec::new();
        let test = self.parse_test(depth + 1)?;
        let body = self.parse_block(depth + 1)?;
        branches.push((test, body));

        while let Some(Token {
            kind: TokenKind::Ident(w),
            ..
        }) = self.peek()
        {
            if w == "elsif" {
                let _ = self.next();
                let t = self.parse_test(depth + 1)?;
                let b = self.parse_block(depth + 1)?;
                branches.push((t, b));
            } else {
                break;
            }
        }

        let else_branch = if let Some(Token {
            kind: TokenKind::Ident(w),
            ..
        }) = self.peek()
            && w == "else"
        {
            let _ = self.next();
            Some(self.parse_block(depth + 1)?)
        } else {
            None
        };

        Ok(SieveCommand::If {
            branches,
            else_branch,
        })
    }

    fn parse_test(&mut self, depth: usize) -> Result<SieveTest, SieveError> {
        if depth > MAX_SIEVE_AST_DEPTH {
            return Err(SieveError::MaxDepthExceeded {
                max: MAX_SIEVE_AST_DEPTH,
            });
        }
        let tok = self.next().ok_or_else(|| SieveError::Syntax {
            pos: self.current_pos(),
            detail: "expected Sieve test".to_owned(),
        })?;
        let TokenKind::Ident(name) = tok.kind else {
            return Err(SieveError::Syntax {
                pos: tok.pos,
                detail: "expected test identifier".to_owned(),
            });
        };

        match name.as_str() {
            "true" => Ok(SieveTest::True),
            "false" => Ok(SieveTest::False),
            "not" => Ok(SieveTest::Not(Box::new(self.parse_test(depth + 1)?))),
            "allof" => Ok(SieveTest::AllOf(self.parse_test_list(depth + 1)?)),
            "anyof" => Ok(SieveTest::AnyOf(self.parse_test_list(depth + 1)?)),
            "exists" => Ok(SieveTest::Exists(self.parse_string_list()?)),
            "size" => self.parse_size_test(),
            "header" => self.parse_header_test(),
            "address" => self.parse_address_test(),
            other => Err(SieveError::Syntax {
                pos: tok.pos,
                detail: format!("unsupported Sieve test '{other}'"),
            }),
        }
    }

    fn parse_test_list(&mut self, depth: usize) -> Result<Vec<SieveTest>, SieveError> {
        match self.next() {
            Some(Token {
                kind: TokenKind::LParen,
                ..
            }) => {}
            other => {
                return Err(SieveError::Syntax {
                    pos: other.map_or(self.current_pos(), |t| t.pos),
                    detail: "expected '(' for test list".to_owned(),
                });
            }
        }
        let mut tests = Vec::new();
        loop {
            tests.push(self.parse_test(depth + 1)?);
            match self.next() {
                Some(Token {
                    kind: TokenKind::Comma,
                    ..
                }) => continue,
                Some(Token {
                    kind: TokenKind::RParen,
                    ..
                }) => return Ok(tests),
                other => {
                    return Err(SieveError::Syntax {
                        pos: other.map_or(self.current_pos(), |t| t.pos),
                        detail: "expected ',' or ')' in test list".to_owned(),
                    });
                }
            }
        }
    }

    fn parse_size_test(&mut self) -> Result<SieveTest, SieveError> {
        let over = match self.next() {
            Some(Token {
                kind: TokenKind::Tag(t),
                ..
            }) if t == "over" => true,
            Some(Token {
                kind: TokenKind::Tag(t),
                ..
            }) if t == "under" => false,
            other => {
                return Err(SieveError::Syntax {
                    pos: other.map_or(self.current_pos(), |t| t.pos),
                    detail: "size test requires :over or :under".to_owned(),
                });
            }
        };
        let bytes = match self.next() {
            Some(Token {
                kind: TokenKind::Number(n),
                ..
            }) => n,
            other => {
                return Err(SieveError::Syntax {
                    pos: other.map_or(self.current_pos(), |t| t.pos),
                    detail: "expected size number".to_owned(),
                });
            }
        };
        Ok(SieveTest::Size { over, bytes })
    }

    fn parse_header_test(&mut self) -> Result<SieveTest, SieveError> {
        let mut match_type = MatchType::Is;
        let mut case_sensitive = false;

        while let Some(Token {
            kind: TokenKind::Tag(tag),
            pos,
        }) = self.peek().cloned()
        {
            let _ = self.next();
            match tag.as_str() {
                "is" => match_type = MatchType::Is,
                "contains" => match_type = MatchType::Contains,
                "matches" => match_type = MatchType::Matches,
                "comparator" => {
                    let comp = self.parse_single_string()?;
                    case_sensitive = comp.eq_ignore_ascii_case("i;octet");
                }
                other => {
                    return Err(SieveError::Syntax {
                        pos,
                        detail: format!("unsupported header tag ':{other}'"),
                    });
                }
            }
        }

        let headers = self.parse_string_list()?;
        let keys = self.parse_string_list()?;
        Ok(SieveTest::Header {
            match_type,
            case_sensitive,
            headers,
            keys,
        })
    }

    fn parse_address_test(&mut self) -> Result<SieveTest, SieveError> {
        let mut part = AddressPart::All;
        let mut match_type = MatchType::Is;
        let mut case_sensitive = false;

        while let Some(Token {
            kind: TokenKind::Tag(tag),
            pos,
        }) = self.peek().cloned()
        {
            let _ = self.next();
            match tag.as_str() {
                "all" => part = AddressPart::All,
                "localpart" => part = AddressPart::LocalPart,
                "domain" => part = AddressPart::Domain,
                "is" => match_type = MatchType::Is,
                "contains" => match_type = MatchType::Contains,
                "matches" => match_type = MatchType::Matches,
                "comparator" => {
                    let comp = self.parse_single_string()?;
                    case_sensitive = comp.eq_ignore_ascii_case("i;octet");
                }
                other => {
                    return Err(SieveError::Syntax {
                        pos,
                        detail: format!("unsupported address tag ':{other}'"),
                    });
                }
            }
        }

        let headers = self.parse_string_list()?;
        let keys = self.parse_string_list()?;
        Ok(SieveTest::Address {
            part,
            match_type,
            case_sensitive,
            headers,
            keys,
        })
    }

    fn parse_single_string(&mut self) -> Result<String, SieveError> {
        match self.next() {
            Some(Token {
                kind: TokenKind::StringLit(s),
                ..
            }) => Ok(s),
            other => Err(SieveError::Syntax {
                pos: other.map_or(self.current_pos(), |t| t.pos),
                detail: "expected string literal".to_owned(),
            }),
        }
    }

    fn parse_string_list(&mut self) -> Result<Vec<String>, SieveError> {
        match self.peek() {
            Some(Token {
                kind: TokenKind::StringLit(_),
                ..
            }) => Ok(vec![self.parse_single_string()?]),
            Some(Token {
                kind: TokenKind::LBracket,
                ..
            }) => {
                let _ = self.next();
                let mut list = Vec::new();
                loop {
                    list.push(self.parse_single_string()?);
                    match self.next() {
                        Some(Token {
                            kind: TokenKind::Comma,
                            ..
                        }) => continue,
                        Some(Token {
                            kind: TokenKind::RBracket,
                            ..
                        }) => return Ok(list),
                        other => {
                            return Err(SieveError::Syntax {
                                pos: other.map_or(self.current_pos(), |t| t.pos),
                                detail: "expected ',' or ']' in string list".to_owned(),
                            });
                        }
                    }
                }
            }
            other => Err(SieveError::Syntax {
                pos: other.map_or(self.current_pos(), |t| t.pos),
                detail: "expected string or string list".to_owned(),
            }),
        }
    }
}
