export function apiUrl(path) {
  const baseUrl = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '')
  return `${baseUrl}${path}`
}

export async function readApiJson(response) {
  const text = await response.text()
  if (!text.trim()) {
    if (response.status === 405 || response.status === 404) {
      throw new Error(
        'Backend API not reached (HTTP ' + response.status + '). Set VITE_API_BASE_URL to your Render backend URL in Vercel Environment Variables and redeploy.',
      )
    }
    throw new Error(
      `The server returned an empty response (HTTP ${response.status}). Check that the backend server is running and VITE_API_BASE_URL is configured.`,
    )
  }
  try {
    return JSON.parse(text)
  } catch {
    const contentType = response.headers.get('content-type') || ''
    if (contentType.includes('text/html')) {
      throw new Error(
        `Received HTML instead of JSON (HTTP ${response.status}). Verify VITE_API_BASE_URL points to your Render backend URL.`,
      )
    }
    throw new Error(`Invalid response from server (HTTP ${response.status}).`)
  }
}
