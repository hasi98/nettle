// SPDX-License-Identifier: GPL-3.0-or-later

import "../remote/remote.css";
import "../rules/rules.css";
import { AskCard } from "./AskCard";
import type { ProtectionPlace } from "./Card";
import { CountriesCard } from "./CountriesCard";
import { GuardCard } from "./GuardCard";
import { outdatedHelp } from "./logic";
import { SitesCard } from "./SitesCard";
import "./protection.css";
import type { Protection } from "./useProtection";

export function ProtectionView({ protection, place }: { protection: Protection; place: ProtectionPlace }) {
  const { ask, sites, countries, guard } = protection;
  if (ask.outdated || countries.outdated || guard.outdated) {
    const help = outdatedHelp(place.computer, place.os);
    return <div className="ar"><div className="ar-empty"><strong>{help.title}</strong><p>{help.text}</p></div></div>;
  }
  return (
    <div className="ar pt">
      <AskCard part={ask} place={place} />
      <SitesCard part={sites} place={place} />
      <div className="pt-pair">
        <CountriesCard part={countries} place={place} />
        <GuardCard part={guard} place={place} />
      </div>
    </div>
  );
}
