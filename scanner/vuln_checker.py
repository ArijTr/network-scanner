import requests

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def get_cves(keyword: str, max_results=5) -> list:
    if not keyword:
        return []
    try:
        r = requests.get(NVD_API, params={
            "keywordSearch": keyword,
            "resultsPerPage": max_results
        }, timeout=10)
        data = r.json()
        return [
            {
                "id":    v["cve"]["id"],
                "score": v["cve"].get("metrics", {})
                                  .get("cvssMetricV31", [{}])[0]
                                  .get("cvssData", {})
                                  .get("baseScore", "N/A"),
                "desc":  v["cve"]["descriptions"][0]["value"]
            }
            for v in data.get("vulnerabilities", [])
        ]
    except Exception as e:
        print(f"   ⚠️  Erreur CVE lookup : {e}")
        return []
