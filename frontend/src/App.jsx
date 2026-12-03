import { Link, Navigate, NavLink, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "./auth";
import { Spinner } from "./components/ui";
import Audit from "./pages/Audit";
import CaseLayout from "./pages/CaseLayout";
import Cases from "./pages/Cases";
import Events from "./pages/Events";
import Findings from "./pages/Findings";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import Timeline from "./pages/Timeline";
import Users from "./pages/Users";

function RequireAuth({ children, role }) {
  const { user, loading, can } = useAuth();
  const location = useLocation();
  if (loading) return <Spinner label="Checking session…" />;
  if (!user) return <Navigate to="/login" state={{ from: location }} replace />;
  if (role && !can(role)) return <div className="page"><p>You need the {role} role to see this page.</p></div>;
  return children;
}

function Shell({ children }) {
  const { user, logout, can } = useAuth();
  const navigate = useNavigate();
  // A deliberate logout starts the next person at the case list, not on the previous user's page.
  const signOut = () => {
    logout();
    navigate("/login", { replace: true });
  };
  return (
    <div className="shell">
      <header className="topbar">
        <Link to="/" className="brand"><span className="logo">◆</span> Log Scan</Link>
        <nav>
          <NavLink to="/" end>Cases</NavLink>
          {can("admin") && <NavLink to="/users">Users</NavLink>}
        </nav>
        <div className="me">
          <span>{user.username}</span>
          <span className="pill">{user.role}</span>
          <button className="ghost" onClick={signOut}>Log out</button>
        </div>
      </header>
      <main>{children}</main>
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/" element={<RequireAuth><Shell><Cases /></Shell></RequireAuth>} />
      <Route path="/users" element={<RequireAuth role="admin"><Shell><Users /></Shell></RequireAuth>} />
      <Route path="/cases/:caseId" element={<RequireAuth><Shell><CaseLayout /></Shell></RequireAuth>}>
        <Route index element={<Overview />} />
        <Route path="events" element={<Events />} />
        <Route path="timeline" element={<Timeline />} />
        <Route path="findings" element={<Findings />} />
        <Route path="audit" element={<RequireAuth role="investigator"><Audit /></RequireAuth>} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
