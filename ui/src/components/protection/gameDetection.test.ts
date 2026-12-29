import { expect, test } from "vitest";
import { suggestions, applyChoices } from "./gameDetection";
import type { Mode } from "../../modesApi";
const mode: Mode = { id:"gaming", auto:false, programs:[], schedule:null, high:[], low:[], blocked:[], websites:[], quiet:true };
const game = "D:\\games\\VALORANT-Win64-Shipping.exe";
const discord = "C:\\chat\\Discord.exe";
test("deduplicates games and ignores launchers, blocked apps and remote paths", () => {
  expect(suggestions([game,game.toUpperCase(),discord,"D:\\RiotClientServices.exe","\\\\server\\game\\cs2.exe"], {...mode,blocked:[discord]}))
    .toEqual([{path:game,label:"VALORANT",voice:false}]);
});
test("voice apps get priority without triggering Gaming or replacing unrelated settings", () => {
  const ts = "D:\\voice\\ts3client_win64.exe";
  expect(suggestions([ts, discord], mode).every(app => app.voice)).toBe(true);
  const changed = applyChoices({...mode,low:[discord, "sync"],high:["call"]},[game],[discord,ts],true);
  expect(changed.programs).toEqual([game]);
  expect(changed.high).toEqual(["call",discord,ts]);
  expect(changed.low).toEqual(["sync"]);
  expect(changed.auto).toBe(true);
});
