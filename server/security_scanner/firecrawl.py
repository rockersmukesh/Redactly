import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


FIRECRAWL_MAP_URL = "https://api.firecrawl.dev/v2/map"
FIRECRAWL_PAGE_LIMIT = 5
FIRECRAWL_RESPONSE_LIMIT = 256 * 1024
FIRECRAWL_TIMEOUT_SECONDS = 15


class FirecrawlError(RuntimeError):
    pass


def discover_site_pages(origin, api_key):
    if not isinstance(api_key, str) or not api_key.strip():
        raise FirecrawlError("Firecrawl enrichment requires FIRECRAWL_API_KEY.")

    payload = json.dumps({
        "url": origin,
        "limit": FIRECRAWL_PAGE_LIMIT,
        "includeSubdomains": False,
        "ignoreQueryParameters": True,
        "sitemap": "skip",
        "timeout": 10000,
    }).encode("utf-8")
    request = Request(
        FIRECRAWL_MAP_URL,
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key.strip()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )

    try:
        with urlopen(request, timeout=FIRECRAWL_TIMEOUT_SECONDS) as response:
            if "application/json" not in response.headers.get("Content-Type", "").lower():
                raise FirecrawlError("Firecrawl returned a non-JSON response.")
            body = response.read(FIRECRAWL_RESPONSE_LIMIT + 1)
    except HTTPError as error:
        if error.code in (401, 403):
            raise FirecrawlError("Firecrawl rejected the API key or denied the map request.") from error
        if error.code == 402:
            raise FirecrawlError("Firecrawl credits are unavailable for this map request.") from error
        if error.code == 429:
            raise FirecrawlError("Firecrawl rate limit reached. Try again later.") from error
        raise FirecrawlError(f"Firecrawl map request failed with HTTP {error.code}.") from error
    except (TimeoutError, URLError, OSError) as error:
        raise FirecrawlError("Firecrawl could not be reached or timed out.") from error

    if len(body) > FIRECRAWL_RESPONSE_LIMIT:
        raise FirecrawlError("Firecrawl returned more map data than the scanner accepts.")
    try:
        result = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise FirecrawlError("Firecrawl returned invalid JSON.") from error
    if not isinstance(result, dict) or result.get("success") is not True:
        raise FirecrawlError("Firecrawl could not map this website.")
    links = result.get("links")
    if not isinstance(links, list):
        raise FirecrawlError("Firecrawl returned an invalid page list.")
    return links[:FIRECRAWL_PAGE_LIMIT]
