use std::ops::Range;

pub const COMMANDS: &[&str] = &[
    "set", "decode", "encode", "verify", "crack", "payload", "scan", "show", "clear", "help",
    "exit", "quit",
];

pub const SET_KEYS: &[&str] = &["token", "secret", "algorithm", "private_key", "wordlist"];

pub const ALGORITHMS: &[&str] = &[
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256",
    "PS384", "PS512", "EdDSA", "none",
];

/// Represents the tab-completion state
pub struct CompletionState {
    pub candidates: Vec<String>,
    pub selected_index: usize,
    original_input: String,
    original_cursor: usize,
    replacement_range: Range<usize>,
}

impl CompletionState {
    /// Apply the currently selected candidate to the input, returning (new_input, new_cursor_pos)
    pub fn apply(&self) -> (String, usize) {
        let replacement = &self.candidates[self.selected_index];
        let before = &self.original_input[..self.replacement_range.start];
        let after = &self.original_input[self.replacement_range.end..];
        let suffix = if after.is_empty() { " " } else { after };
        let new_input = format!("{before}{replacement}{suffix}");
        let separator_len = suffix.chars().next().map_or(0, char::len_utf8);
        let new_cursor = before.len() + replacement.len() + separator_len;
        (new_input, new_cursor)
    }

    /// Restore the input and cursor as they were before completion started.
    pub fn cancel(self) -> (String, usize) {
        (self.original_input, self.original_cursor)
    }

    /// Move selection to the next candidate
    pub fn next(&mut self) {
        if !self.candidates.is_empty() {
            self.selected_index = (self.selected_index + 1) % self.candidates.len();
        }
    }

    /// Move selection to the previous candidate
    pub fn prev(&mut self) {
        if !self.candidates.is_empty() {
            self.selected_index = if self.selected_index == 0 {
                self.candidates.len() - 1
            } else {
                self.selected_index - 1
            };
        }
    }
}

/// Compute completions for the given input at the given cursor position.
/// Returns None if no completions are available.
pub fn compute_completions(input: &str, cursor_pos: usize) -> Option<CompletionState> {
    // Clamp to a character boundary before slicing at the cursor.
    let mut end = cursor_pos.min(input.len());
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let line_up_to_cursor = &input[..end];
    let parts: Vec<&str> = line_up_to_cursor.split_whitespace().collect();
    // Match split_whitespace's Unicode boundaries so replacements start at valid byte offsets.
    let at_word_boundary = line_up_to_cursor.ends_with(char::is_whitespace);
    let is_set = parts
        .first()
        .is_some_and(|part| part.eq_ignore_ascii_case("set"));

    let (prefix_start, candidates) = match parts.len() {
        0 => {
            let candidates: Vec<String> = COMMANDS.iter().map(|c| c.to_string()).collect();
            (end, candidates)
        }
        1 if !at_word_boundary => {
            let prefix = parts[0].to_ascii_lowercase();
            let candidates: Vec<String> = COMMANDS
                .iter()
                .filter(|c| c.starts_with(&prefix))
                .map(|c| c.to_string())
                .collect();
            (end - prefix.len(), candidates)
        }
        1 if at_word_boundary && is_set => {
            let candidates: Vec<String> = SET_KEYS.iter().map(|k| k.to_string()).collect();
            (end, candidates)
        }
        2 if !at_word_boundary && is_set => {
            let prefix = parts[1];
            let candidates: Vec<String> = SET_KEYS
                .iter()
                .filter(|k| k.starts_with(prefix))
                .map(|k| k.to_string())
                .collect();
            (end - prefix.len(), candidates)
        }
        2 if at_word_boundary && is_set && parts[1] == "algorithm" => {
            let candidates: Vec<String> = ALGORITHMS.iter().map(|a| a.to_string()).collect();
            (end, candidates)
        }
        3 if !at_word_boundary && is_set && parts[1] == "algorithm" => {
            let prefix = parts[2].to_ascii_lowercase();
            let candidates: Vec<String> = ALGORITHMS
                .iter()
                .filter(|a| a.to_ascii_lowercase().starts_with(&prefix))
                .map(|a| a.to_string())
                .collect();
            (end - prefix.len(), candidates)
        }
        _ => return None,
    };

    if candidates.is_empty() {
        return None;
    }

    // Include the part of the current word after the cursor in the replacement.
    let suffix_start = end
        + input[end..]
            .find(char::is_whitespace)
            .unwrap_or(input.len() - end);
    Some(CompletionState {
        candidates,
        selected_index: 0,
        original_input: input.to_owned(),
        original_cursor: end,
        replacement_range: prefix_start..suffix_start,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_input_shows_all_commands() {
        let state = compute_completions("", 0).unwrap();
        assert_eq!(state.candidates.len(), COMMANDS.len());
        assert_eq!(state.replacement_range.start, 0);
    }

    #[test]
    fn test_partial_command() {
        let state = compute_completions("dec", 3).unwrap();
        assert_eq!(state.candidates, vec!["decode"]);
        assert_eq!(state.replacement_range.start, 0);
    }

    #[test]
    fn completion_matches_command_and_algorithm_casing_accepted_by_the_shell() {
        for (input, completed) in [
            ("DeC", "decode "),
            ("SET to", "SET token "),
            ("SET algorithm edd", "SET algorithm EdDSA "),
        ] {
            let state = compute_completions(input, input.len()).unwrap();
            assert_eq!(state.apply(), (completed.to_owned(), completed.len()));
        }
    }

    #[test]
    fn test_set_suggests_keys() {
        let state = compute_completions("set ", 4).unwrap();
        assert_eq!(state.candidates.len(), SET_KEYS.len());
    }

    #[test]
    fn test_set_partial_key() {
        let state = compute_completions("set to", 6).unwrap();
        assert_eq!(state.candidates, vec!["token"]);
        assert_eq!(state.replacement_range.start, 4);
    }

    #[test]
    fn test_set_algorithm_suggests_algorithms() {
        let state = compute_completions("set algorithm ", 14).unwrap();
        assert_eq!(state.candidates.len(), ALGORITHMS.len());
    }

    #[test]
    fn test_set_algorithm_partial() {
        let state = compute_completions("set algorithm HS", 16).unwrap();
        assert_eq!(state.candidates, vec!["HS256", "HS384", "HS512"]);
    }

    #[test]
    fn test_set_algorithm_completes_es512() {
        let input = "set algorithm ES5";
        let state = compute_completions(input, input.len()).unwrap();
        assert_eq!(state.candidates, vec!["ES512"]);
    }

    #[test]
    fn test_no_completions() {
        let result = compute_completions("decode some_token", 17);
        assert!(result.is_none());
    }

    #[test]
    fn test_apply_completion() {
        let state = compute_completions("dec", 3).unwrap();
        let (new_input, new_cursor) = state.apply();
        assert_eq!(new_input, "decode ");
        assert_eq!(new_cursor, 7);
    }

    #[test]
    fn test_multibyte_whitespace_does_not_panic() {
        for ws in ["\u{3000}", "\u{a0}", "\u{2003}"] {
            let input = format!("set{ws}");
            let (new_input, new_cursor) = compute_completions(&input, input.len()).unwrap().apply();
            assert_eq!(new_input, format!("set{ws}token "));
            assert_eq!(new_cursor, new_input.len());
        }
    }

    #[test]
    fn test_multibyte_word_completion_boundary_safe() {
        let input = "set \u{3000}";
        let (new_input, new_cursor) = compute_completions(input, 5).unwrap().apply();
        assert_eq!(new_input, "set token\u{3000}");
        assert_eq!(new_cursor, new_input.len());
    }

    #[test]
    fn test_next_prev() {
        let mut state = compute_completions("set algorithm HS", 16).unwrap();
        state.next();
        assert_eq!(state.selected_index, 1);
        state.next();
        assert_eq!(state.selected_index, 2);
        state.next();
        assert_eq!(state.selected_index, 0); // wraps around
        state.prev();
        assert_eq!(state.selected_index, 2); // wraps back
    }
}
