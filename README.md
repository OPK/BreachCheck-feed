# breachcheck-feed

A daily list of device models with flaws known to be exploited. `feed.json` is the published list.

This project builds the list using CISA KEV data, the NVD API and the hand-kept `watchlist.json`. Any matching errors are ours. See NOTICE.md.
This product uses the NVD API but is not endorsed or certified by the NVD.

The compiled list in `feed.json` is licensed under CC BY 4.0 — see DATA-LICENSE.md. The code is all rights reserved — see LICENSE.

## Turn it on
1. Create a **public** GitHub repo called `breachcheck-feed`, with `main` as the branch.
2. Add these files. The job starts when `build_feed.py` reaches `main`.
3. It then runs every day. To run it by hand, open Actions > Daily feed > Run workflow.

An NVD API key is optional. Add it as a repo secret called `NVD_API_KEY`, never in a file.

## Work in the browser
On GitHub, choose Code > Codespaces > Create codespace. The tests run by themselves. To build the live list by hand, run `python3 build_feed.py`.

## Edit the watchlist
`watchlist.json` is empty on purpose. Only add entries you have the right to republish, and note the source. Use exact model names. Avoid generic ones such as "Smart TV".

A model match doesn't prove that a device has been hacked.
