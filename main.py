import json
import re
import requests
import os
import sys
import time


# nexus_al2023-3.82.0-08_2025-08-11.txt
def main():
    file_input = (
        sys.argv[1]
        if len(sys.argv) > 1
        else sys.exit("Usage: python main.py <input_file>")
    )
    if not os.path.isfile(file_input):
        sys.exit(f"File not found: {file_input}")
    print(f"reading {file_input}...")
    with open(file_input, "r") as file:
        content = file.read()

    # Extract the GHSA-xxxx-xxxx-xxxx using regex
    ghsa_pattern = r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}"
    matches = re.findall(ghsa_pattern, content)

    vulnerability_data = []

    # Remove redundant, only process unique GHSA ID
    unique_ghsa_ids = sorted(list(set(matches)))

    for ghsa_id in unique_ghsa_ids:
        json_data = lookup_cve(ghsa_id)
        if json_data:
            result = {
                "ghsa_id": ghsa_id,
                "cve_id": json_data.get("aliases", []),
                "summary": json_data.get("summary", ""),
            }
            # result = get_cve_data(json_data)
            vulnerability_data.append(result)
            print(f"Processed GHSA ID: {str(result['ghsa_id'])}")
            print("-" * 40)
        time.sleep(1)

    write_to_file(file_input, vulnerability_data)


def write_to_file(input_file, data):
    input_file_name = os.path.splitext(os.path.basename(input_file))[0]
    output_file = f"{input_file_name}_cve.json"
    with open(output_file, "w") as file:
        json.dump(data, file, indent=4)


def lookup_cve(ghsa_id):
    """
    Query the OSV.dev API for a given GHSA ID.
    """

    url = f"https://api.osv.dev/v1/vulns/{ghsa_id}"
    try:
        response = requests.get(url)
        response.raise_for_status()  # Raise an error for bad responses
        # json_response = json.loads(response.text)
        return response.json()
    except Exception as e:
        print(f"Error fetching data for {ghsa_id}: {e}")
        return None


def get_cve_data(json_response):
    """
    Extract relevant CVE data from the JSON response.
    """
    if not json_response:
        return None
    cve_data = {
        "ghsa_id": json_response.get("id"),
        "summary": json_response.get("summary"),
        "cve_id": json_response.get("aliases", []),
        "affected": json_response.get("affected", []),
        "references": json_response.get("references", []),
        "published": json_response.get("published"),
        "modified": json_response.get("modified"),
    }
    return cve_data


if __name__ == "__main__":
    main()
