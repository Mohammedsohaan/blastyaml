'use client';

import { useEffect, useRef } from 'react';
import { defaultKeymap, history, historyKeymap } from '@codemirror/commands';
import { yaml } from '@codemirror/lang-yaml';
import { HighlightStyle, syntaxHighlighting } from '@codemirror/language';
import {
  EditorState,
  RangeSetBuilder,
  StateEffect,
  StateField,
} from '@codemirror/state';
import {
  Decoration,
  EditorView,
  drawSelection,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
  type DecorationSet,
} from '@codemirror/view';
import { tags } from '@lezer/highlight';
import type { Finding, SourceRange } from '@/workers/client';

export interface YamlEditorPaneProps {
  value: string;
  onChange: (nextYaml: string) => void;
  findings: Finding[];
  selectedFinding: Finding | null;
  parseErrorCount: number;
  lineCount: number;
}

interface HighlightPayload {
  selectedRange: SourceRange | null;
  findings: Finding[];
}

const setHighlightsEffect = StateEffect.define<HighlightPayload>();

const blastDarkTheme = EditorView.theme(
  {
    '&': {
      height: '100%',
      backgroundColor: '#09090b',
      color: '#e4e4e7',
      fontFamily: 'var(--font-geist-mono), ui-monospace, monospace',
      fontSize: '12.5px',
    },
    '.cm-scroller': {
      overflow: 'auto',
      lineHeight: '1.6',
      fontFamily: 'var(--font-geist-mono), ui-monospace, monospace',
    },
    '.cm-content': {
      padding: '12px 0',
      caretColor: '#ef4444',
    },
    '.cm-gutters': {
      backgroundColor: '#09090b',
      color: '#52525b',
      borderRight: '1px solid #27272a',
      userSelect: 'none',
    },
    '.cm-lineNumbers .cm-gutterElement': {
      padding: '0 12px 0 10px',
      minWidth: '40px',
    },
    '.cm-activeLine': {
      backgroundColor: 'rgba(255, 255, 255, 0.03)',
    },
    '.cm-activeLineGutter': {
      backgroundColor: '#111113',
      color: '#a1a1aa',
    },
    '.cm-selectionBackground, ::selection': {
      backgroundColor: 'rgba(239, 68, 68, 0.22) !important',
    },
    '.cm-cursor': {
      borderLeftColor: '#ef4444',
      borderLeftWidth: '2px',
    },
    '.cm-by-finding-line': {
      backgroundColor: 'rgba(245, 158, 11, 0.07)',
    },
    '.cm-by-finding-critical': {
      backgroundColor: 'rgba(239, 68, 68, 0.11)',
    },
    '.cm-by-selected-line': {
      backgroundColor: 'rgba(239, 68, 68, 0.18)',
      boxShadow: 'inset 2px 0 0 #ef4444',
    },
    '.cm-by-selected-span': {
      backgroundColor: 'rgba(239, 68, 68, 0.30)',
      outline: '1px solid rgba(239, 68, 68, 0.75)',
    },
  },
  { dark: true },
);

const blastYamlHighlight = HighlightStyle.define([
  { tag: tags.propertyName, color: '#93c5fd' },
  { tag: tags.string, color: '#a7f3d0' },
  { tag: tags.number, color: '#fde68a' },
  { tag: tags.bool, color: '#fca5a5' },
  { tag: tags.null, color: '#a1a1aa' },
  { tag: tags.comment, color: '#71717a', fontStyle: 'italic' },
  { tag: tags.punctuation, color: '#71717a' },
  { tag: tags.keyword, color: '#f87171' },
]);

function buildDecorationSet(
  doc: EditorState['doc'],
  payload: HighlightPayload,
): DecorationSet {
  const lineDecorations = new Map<number, string>();

  for (const f of payload.findings) {
    const lineNum = Math.min(Math.max(1, f.range.start.line), doc.lines);
    const existing = lineDecorations.get(lineNum);
    if (f.severity === 'critical') {
      lineDecorations.set(lineNum, 'cm-by-finding-critical');
    } else if (!existing) {
      lineDecorations.set(lineNum, 'cm-by-finding-line');
    }
  }

  let selectedLine: number | null = null;
  let spanFrom: number | null = null;
  let spanTo: number | null = null;

  if (payload.selectedRange) {
    selectedLine = Math.min(
      Math.max(1, payload.selectedRange.start.line),
      doc.lines,
    );
    lineDecorations.set(selectedLine, 'cm-by-selected-line');

    const rawFrom = payload.selectedRange.start.offset;
    const rawTo = payload.selectedRange.end.offset;
    const clampedFrom = Math.max(0, Math.min(rawFrom, doc.length));
    const clampedTo = Math.max(clampedFrom, Math.min(rawTo, doc.length));
    if (clampedTo > clampedFrom) {
      spanFrom = clampedFrom;
      spanTo = clampedTo;
    }
  }

  // RangeSetBuilder requires decorations added strictly in ascending `from` position
  const entries: Array<{ from: number; to: number; deco: Decoration }> = [];
  for (const [lineNum, cls] of lineDecorations.entries()) {
    const line = doc.line(lineNum);
    entries.push({
      from: line.from,
      to: line.from,
      deco: Decoration.line({ attributes: { class: cls } }),
    });
  }
  if (spanFrom !== null && spanTo !== null) {
    entries.push({
      from: spanFrom,
      to: spanTo,
      deco: Decoration.mark({ class: 'cm-by-selected-span' }),
    });
  }

  entries.sort((a, b) => {
    if (a.from !== b.from) return a.from - b.from;
    // Line decorations (empty range at line.from) must come before mark decorations at same offset
    return a.to - b.to;
  });

  const builder = new RangeSetBuilder<Decoration>();
  for (const item of entries) {
    builder.add(item.from, item.to, item.deco);
  }
  return builder.finish();
}

const highlightsField = StateField.define<DecorationSet>({
  create() {
    return Decoration.none;
  },
  update(decorations, tr) {
    for (const effect of tr.effects) {
      if (effect.is(setHighlightsEffect)) {
        return buildDecorationSet(tr.state.doc, effect.value);
      }
    }
    if (tr.docChanged) {
      return decorations.map(tr.changes);
    }
    return decorations;
  },
  provide: (f) => EditorView.decorations.from(f),
});

export function YamlEditorPane({
  value,
  onChange,
  findings,
  selectedFinding,
  parseErrorCount,
  lineCount,
}: YamlEditorPaneProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  const syncingExternalRef = useRef(false);

  useEffect(() => {
    onChangeRef.current = onChange;
  }, [onChange]);

  useEffect(() => {
    const host = containerRef.current;
    if (!host) return;

    const state = EditorState.create({
      doc: value,
      extensions: [
        lineNumbers(),
        highlightActiveLineGutter(),
        highlightActiveLine(),
        drawSelection(),
        history(),
        keymap.of([...defaultKeymap, ...historyKeymap]),
        yaml(),
        syntaxHighlighting(blastYamlHighlight),
        blastDarkTheme,
        highlightsField,
        EditorView.updateListener.of((update) => {
          if (update.docChanged && !syncingExternalRef.current) {
            onChangeRef.current(update.state.doc.toString());
          }
        }),
      ],
    });

    const view = new EditorView({
      state,
      parent: host,
    });
    viewRef.current = view;

    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // Initial editor mount only; external value updates are synced below
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Sync external YAML updates (preset switches, Auto-Harden / Apply Patch)
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current === value) return;

    syncingExternalRef.current = true;
    try {
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
      });
    } finally {
      syncingExternalRef.current = false;
    }
  }, [value]);

  // Apply finding & selected-range highlights and scroll to selected finding
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;

    const selectedRange = selectedFinding?.range ?? null;
    const effects: StateEffect<unknown>[] = [
      setHighlightsEffect.of({ selectedRange, findings }),
    ];

    if (selectedRange) {
      const targetLine = Math.min(
        Math.max(1, selectedRange.start.line),
        view.state.doc.lines,
      );
      const pos = view.state.doc.line(targetLine).from;
      effects.push(EditorView.scrollIntoView(pos, { y: 'center' }));
    }

    view.dispatch({ effects });
  }, [findings, selectedFinding]);

  return (
    <section
      aria-label="Workflow YAML editor"
      className="flex min-h-0 flex-1 flex-col border-b border-zinc-800 bg-[#09090b] lg:border-b-0 lg:border-r"
    >
      <div className="flex items-center justify-between border-b border-zinc-800 bg-[#111113] px-3 py-1.5 font-mono text-[11px] text-zinc-400">
        <div className="flex items-center gap-2">
          <span className="text-zinc-200">.github/workflows/workflow.yml</span>
          <span className="text-zinc-600">|</span>
          <span className="tabular-nums">{lineCount} lines</span>
        </div>
        <div className="flex items-center gap-3">
          {selectedFinding && (
            <span className="text-red-400 tabular-nums">
              {selectedFinding.ruleId} @ L{selectedFinding.range.start.line}:
              {selectedFinding.range.start.col}
            </span>
          )}
          <span
            className={
              parseErrorCount > 0 ? 'text-red-400' : 'text-zinc-500'
            }
          >
            {parseErrorCount > 0
              ? `${parseErrorCount} YAML ERROR${parseErrorCount > 1 ? 'S' : ''}`
              : 'YAML AST OK'}
          </span>
        </div>
      </div>

      <div
        ref={containerRef}
        className="min-h-0 flex-1 overflow-hidden bg-[#09090b]"
      />
    </section>
  );
}
