// SPDX-License-Identifier: GPL-3.0-or-later

export interface ParsedAlertData {
  exe_path?: string;
  sha256?: string;
  direction?: string;
  peak_at?: number;
  domains?: string[];
  /** The automatic rule whose allowance is used up. Such an alert has the kind of the data plan. */
  auto_rule_id?: number;
  hosts?: Array<{ host: string; country_code?: string | null; bytes?: number }>;
}

export function parseAlertData(raw: string): ParsedAlertData {
  try {
    return (JSON.parse(raw) as ParsedAlertData | null) ?? {};
  } catch {
    return {};
  }
}
