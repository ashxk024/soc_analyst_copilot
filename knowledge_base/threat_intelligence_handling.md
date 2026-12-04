# Using Threat Intelligence Matches

## What a match means
An IP address that matches a threat intelligence indicator has been associated with malicious
activity by the feed provider. It does not prove that the current activity is malicious: addresses
change owners, cloud and VPN addresses are shared, and feeds contain false positives.

## Validating an indicator
1. Check the age and confidence of the indicator and the feed's reputation.
2. Determine what the address is today (hosting provider, cloud, residential, Tor exit node).
3. Look at the direction and type of traffic: inbound scanning is common; outbound connections or downloads from the address are more serious.
4. Correlate with other signals on the same host: authentication success, new processes, downloads.

## Investigation steps
- Search all logs for the address across the environment and the full time range available.
- If the address appears in a command line or URL (for example a download), identify the downloaded file and its hash.
- Record the indicator, the evidence and your conclusion so the feed can be tuned.

## Response
- Block confirmed malicious addresses at the firewall and proxy.
- Treat outbound communication to staging or command-and-control infrastructure as a potential compromise of the host (T1071, T1105).
