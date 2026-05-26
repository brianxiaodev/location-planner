import { useEffect, useMemo, useState } from 'react'
import './App.css'

type User = {
  id: string
  email: string
  display_name: string
}

type AuthMode = 'login' | 'register'

const API_URL = import.meta.env.VITE_API_URL ?? 'http://localhost:3001'

function App() {
  const [user, setUser] = useState<User | null>(null)
  const [mode, setMode] = useState<AuthMode>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [message, setMessage] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const googleAuthUrl = useMemo(() => `${API_URL}/auth/google`, [])

  useEffect(() => {
    async function loadSession() {
      setLoading(true)
      try {
        const response = await fetch(`${API_URL}/auth/me`, {
          credentials: 'include',
        })
        if (!response.ok) {
          setUser(null)
          return
        }
        const payload = await response.json()
        setUser(payload.user)
      } catch (error) {
        console.error(error)
      } finally {
        setLoading(false)
      }
    }

    loadSession()
  }, [])

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setLoading(true)
    setMessage(null)

    const endpoint = mode === 'login' ? '/auth/login' : '/auth/register'
    const body = mode === 'login'
      ? { email, password }
      : { email, password, displayName }

    try {
      const response = await fetch(`${API_URL}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(body),
      })

      const data = await response.json()
      if (!response.ok) {
        setMessage(data.error ?? 'Authentication failed')
        return
      }

      if (data.user) {
        setUser(data.user)
        setEmail('')
        setPassword('')
        setDisplayName('')
        setMessage(null)
      }
    } catch (error) {
      console.error(error)
      setMessage('Unable to reach the API')
    } finally {
      setLoading(false)
    }
  }

  const handleLogout = async () => {
    setLoading(true)
    try {
      await fetch(`${API_URL}/auth/logout`, {
        method: 'POST',
        credentials: 'include',
      })
      setUser(null)
      setMessage('Logged out successfully')
    } catch (error) {
      console.error(error)
      setMessage('Logout failed')
    } finally {
      setLoading(false)
    }
  }

  if (loading && user === null) {
    return <div className="app-shell">Loading session...</div>
  }

  if (user) {
    return (
      <div className="app-shell">
        <header className="header">
          <h1>Welcome, {user.display_name}</h1>
          <button onClick={handleLogout} disabled={loading}>
            Sign out
          </button>
        </header>

        <section className="card">
          <h2>Auth is working</h2>
          <p>
            Your session is stored in an HTTP-only cookie. You can now build the shared dashboard and map.
          </p>
          <p>{message}</p>
        </section>
      </div>
    )
  }

  return (
    <div className="app-shell">
      <section className="card">
        <h1>{mode === 'login' ? 'Sign in' : 'Create account'}</h1>
        <form onSubmit={handleSubmit}>
          <label>
            Email
            <input
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              required
            />
          </label>

          <label>
            Password
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
              minLength={6}
            />
          </label>

          {mode === 'register' && (
            <label>
              Display name
              <input
                type="text"
                value={displayName}
                onChange={(event) => setDisplayName(event.target.value)}
                required
              />
            </label>
          )}

          <button type="submit" disabled={loading}>
            {mode === 'login' ? 'Sign in' : 'Register'}
          </button>
        </form>

        <div className="separator">or</div>

        <button
          type="button"
          className="google-button small-button"
          onClick={() => {
            window.location.href = googleAuthUrl
          }}
          aria-label="Continue with Google"
        >
          <img src="https://fonts.gstatic.com/s/i/productlogos/googleg/v6/24px.svg" alt="Google" width={20} height={20} />
          Continue with Google
        </button>

        {message && <p className="message">{message}</p>}

        <button
          type="button"
          className="secondary-button small-button"
          onClick={() => {
            setMode(mode === 'login' ? 'register' : 'login')
            setMessage(null)
          }}
        >
          {mode === 'login' ? 'Create an account' : 'Already have an account? Sign in'}
        </button>
      </section>
    </div>
  )
}

export default App
