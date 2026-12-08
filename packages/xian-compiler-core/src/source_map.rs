use std::ops::Range;

use crate::diagnostic::{CompilerDiagnostic, SourceRange};

/// A syntax node's emitted byte range and its range in the authored source.
pub(crate) struct SourceOrigin {
    pub(crate) emitted: Range<usize>,
    pub(crate) authored: SourceRange,
}

impl SourceOrigin {
    fn covers(&self, reported: &Range<usize>, eof: usize) -> bool {
        if reported.is_empty() {
            return self.emitted.contains(&reported.start)
                || reported.start == eof && self.emitted.end == eof;
        }
        self.emitted.start <= reported.start && reported.end <= self.emitted.end
    }
}

pub(crate) fn remap_diagnostics(
    rendered: &str,
    origins: &[SourceOrigin],
    diagnostics: &mut [CompilerDiagnostic],
) {
    let lines = LineOffsets::new(rendered);
    for diagnostic in diagnostics {
        if let Some(range) = diagnostic.range {
            let reported = lines.offset(range.start_line, range.start_column)
                ..lines.offset(range.end_line, range.end_column);
            // A parser error can point into generated punctuation. In that case
            // use the smallest enclosing source construct rather than guessing
            // a column inside text that the author did not write.
            diagnostic.range = origins
                .iter()
                .filter(|origin| origin.covers(&reported, rendered.len()))
                .min_by_key(|origin| origin.emitted.len())
                .map(|origin| origin.authored);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on_line(line: u32) -> SourceRange {
        SourceRange {
            start_line: line,
            start_column: 0,
            end_line: line,
            end_column: 1,
        }
    }

    #[test]
    fn point_ranges_use_the_starting_token_or_the_last_token_at_eof() {
        let text = "😀a😁";
        let origins = [
            SourceOrigin {
                emitted: 0..4,
                authored: on_line(10),
            },
            SourceOrigin {
                emitted: 4..5,
                authored: on_line(12),
            },
            SourceOrigin {
                emitted: 5..9,
                authored: on_line(14),
            },
        ];
        for (column, expected_line) in [(1, 12), (2, 14), (3, 14)] {
            let diagnostic =
                CompilerDiagnostic::error("xian.test", "expected point").with_range(SourceRange {
                    start_line: 1,
                    start_column: column,
                    end_line: 1,
                    end_column: column,
                });
            let mut diagnostics = [diagnostic];
            remap_diagnostics(text, &origins, &mut diagnostics);
            assert_eq!(diagnostics[0].range, Some(on_line(expected_line)));
        }
    }
}

struct LineOffsets<'a> {
    text: &'a str,
    starts: Vec<usize>,
}

impl<'a> LineOffsets<'a> {
    fn new(text: &'a str) -> Self {
        let starts = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(offset, _)| offset + 1))
            .collect();
        Self { text, starts }
    }

    fn offset(&self, line: u32, column: u32) -> usize {
        let index = line.saturating_sub(1) as usize;
        let Some(&start) = self.starts.get(index) else {
            return self.text.len();
        };
        let end = self
            .starts
            .get(index + 1)
            .map_or(self.text.len(), |next| next - 1);
        self.text[start..end]
            .char_indices()
            .nth(column as usize)
            .map_or(end, |(offset, _)| start + offset)
    }
}
