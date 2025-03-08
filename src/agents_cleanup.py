import os
import requests
from urllib3.exceptions import InsecureRequestWarning
from datetime import datetime, timezone

def agents_cleanup(wazuh_url, username, password, threshold_seconds):
    # Suppress InsecureRequestWarning from urllib3
    requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)

    # Authenticate to Wazuh manager API
    auth_url = f'{wazuh_url}/security/user/authenticate?raw=true'
    response = requests.post(auth_url, auth=(username, password), verify=False)
    token = response.text

    # Set up headers for subsequent requests
    headers = {'Authorization': f'Bearer {token}'}

    # Get the list of agents
    agents_url = f'{wazuh_url}/agents'
    response = requests.get(agents_url, headers=headers, verify=False)
    agents = response.json()['data']['affected_items']

    # Create a list to store agent IDs to remove
    agent_ids_to_remove = []

    # Filter never connected and disconnected agents
    for agent in agents:
        if agent['status'] == 'never_connected':
            agent_ids_to_remove.append(agent['id'])
        elif agent['status'] == 'disconnected':
            disconnection_time_str = agent.get('disconnection_time')
            if disconnection_time_str:
                disconnection_time = (
                    datetime.fromisoformat(disconnection_time_str)
                    .replace(tzinfo=timezone.utc)
                )
                current_time = datetime.now(timezone.utc)
                time_difference = (
                    (current_time - disconnection_time).total_seconds()
                )
                if time_difference > threshold_seconds:
                    agent_ids_to_remove.append(agent['id'])

    # Remove the agents using the `agent_ids_to_remove` list
    if agent_ids_to_remove:
        remove_url = (
            f'{wazuh_url}/agents?pretty=true&older_than=0s'
            f'&agents_list={",".join(agent_ids_to_remove)}&status=all'
        )
        response = requests.delete(remove_url, headers=headers, verify=False)
        if response.status_code == 200:
            print("Agents removed successfully.", flush=True)
        else:
            print(f"Failed to remove agents, "
                  f"Status Code: {response.status_code}", flush=True)
    else:
        print("No agents to remove.", flush=True)

if __name__ == "__main__":
    wazuh_url = os.getenv('WAZUH_URL', 'https://localhost:55000')
    username = os.getenv('WAZUH_USERNAME', 'wazuh-wui')
    password = os.getenv('WAZUH_PASSWORD', 'password')
    threshold_seconds = int(os.getenv('THRESHOLD_SECONDS', 3600))

    agents_cleanup(wazuh_url, username, password, threshold_seconds)
