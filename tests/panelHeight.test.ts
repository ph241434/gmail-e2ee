import { expect, test } from "vitest";
import { heightForLength } from "../extension/panelHeight";

test("the reader panel grows in a few steps and stops at the largest", () => {
  const heights = Array.from({ length: 10_000 }, (_, length) => heightForLength(length));
  expect(new Set(heights).size).toBe(6);
  expect(heights).toEqual([...heights].sort((left, right) => left - right));
  expect(heightForLength(5_000_000)).toBe(heights.at(-1));
});
