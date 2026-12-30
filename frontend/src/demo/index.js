import { createDemoBackend } from './backend';

let backend;

/** Load the recorded data once, then answer an API call from it. */
export async function demoRequest(method, path, params, body) {
  backend ??= fetch(`${import.meta.env.BASE_URL}demo-data.json`).then(async (res) => {
    if (!res.ok) throw new Error(`Couldn't load the demo's data (${res.status})`);
    return createDemoBackend(await res.json());
  });
  return (await backend)(method, path, params, body);
}
