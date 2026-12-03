// Plotly is large (~3.5 MB), so it is loaded only when the first chart appears,
// not on the login page or the cases list.
import { Suspense, lazy } from "react";

const PlotImpl = lazy(() => import("./PlotImpl"));

export default function Plot(props) {
  return (
    <Suspense fallback={<div className="spinner" style={{ height: props.height || 260 }}>Loading chart…</div>}>
      <PlotImpl {...props} />
    </Suspense>
  );
}
