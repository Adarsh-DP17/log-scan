import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, login as apiLogin, setUnauthorizedHandler, tokenStore } from "./api";

// The token lives in sessionStorage: it survives a page refresh but is gone when the tab closes.
// Roles come from the server (/auth/me); the UI hides buttons, but the API is what enforces them.

const AuthContext = createContext(null);
const RANK = { analyst: 0, investigator: 1, admin: 2 };

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(Boolean(tokenStore.get()));

  const logout = useCallback(() => {
    tokenStore.clear();
    setUser(null);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(logout); // expired or revoked token -> back to login
    if (!tokenStore.get()) return;
    api("/auth/me")
      .then(setUser)
      .catch(logout)
      .finally(() => setLoading(false));
  }, [logout]);

  const login = async (username, password) => {
    const { access_token } = await apiLogin(username, password);
    tokenStore.set(access_token);
    setUser(await api("/auth/me"));
  };

  const can = (role) => Boolean(user) && RANK[user.role] >= RANK[role];

  return (
    <AuthContext.Provider value={{ user, loading, login, logout, can }}>{children}</AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
