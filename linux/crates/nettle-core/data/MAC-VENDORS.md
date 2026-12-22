# MAC address assignments

`mac-vendors.bin` is a compact, offline index generated from the IEEE Registration Authority public listings. Only assignment prefixes and organization names are included. No address records are bundled.

Sources
- https://standards-oui.ieee.org/oui/oui.csv (MA-L)
- https://standards-oui.ieee.org/oui28/mam.csv (MA-M)
- https://standards-oui.ieee.org/oui36/oui36.csv (MA-S)
- https://regauth.standards.ieee.org/standards-ra-web/pub/view.html

Source SHA-256 values for this snapshot
- oui.csv: 6B78992C2999F27A8AD5AD04DDCA330BF813B81AED6C13E780A3467FC6337C3A
- mam.csv: 3800071414EA74A7DB2D6C4D8C349C8337FF1CDAE628EAE7A99D415352E45F31
- oui36.csv: 9049430FFBBAA3F54E67E99883DC3DC370E94D4B8BDF3FCF9851BA52229A5316

To refresh manually, download the three CSV files from IEEE into a temporary directory, then run

    node scripts/build-mac-vendors.mjs <csv-directory> crates/nettle-core/data/mac-vendors.bin

The script also accepts `--download` to fetch the public files. IEEE limits downloads to one per day. The app performs no network requests for vendor lookup.

The registered organization may be the network adapter or chipset supplier. Locally administered addresses and private listings cannot reliably identify a company. Review IEEE's applicable terms before redistributing a release.
