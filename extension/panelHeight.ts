/** Heights the reader panel can have while it shows a result. Longer text scrolls inside it. */
const STEPS = [180, 320, 560, 1_000, 1_800, 3_200];

/** Characters expected on a line. Low, because most mail has short lines and paragraphs. */
const CHARACTERS_PER_LINE = 40;
const LINE_HEIGHT = 23;
/** The status line, the space around the text, and a warning if there is one. */
const AROUND_TEXT = 110;

/**
 * The reader panel's height for a text of this many characters. It depends on that number
 * alone, in coarse steps, and never on how the text is laid out or on the panel's width.
 */
export function heightForLength(length: number): number {
  const wanted = AROUND_TEXT + Math.ceil(length / CHARACTERS_PER_LINE) * LINE_HEIGHT;
  return STEPS.find((step) => step >= wanted) ?? STEPS[STEPS.length - 1];
}
