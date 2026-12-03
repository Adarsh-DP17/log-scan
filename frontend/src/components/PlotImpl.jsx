// Plotly wrapper. Uses the small "dist-min" bundle and a shared look for every chart.
import Plotly from "plotly.js-dist-min";
import createPlotlyComponent from "react-plotly.js/factory";

const BasePlot = createPlotlyComponent(Plotly);

const BASE_LAYOUT = {
  margin: { l: 48, r: 16, t: 8, b: 40 },
  paper_bgcolor: "rgba(0,0,0,0)",
  plot_bgcolor: "rgba(0,0,0,0)",
  font: { family: "Inter, system-ui, sans-serif", size: 12, color: "#3b4252" },
  xaxis: { gridcolor: "#eceff4", zeroline: false },
  yaxis: { gridcolor: "#eceff4", zeroline: false },
  hoverlabel: { font: { family: "Inter, system-ui, sans-serif" } },
  showlegend: false,
};

export default function Plot({ data, layout = {}, height = 260, onClick, config = {} }) {
  return (
    <BasePlot
      data={data}
      layout={{
        ...BASE_LAYOUT,
        ...layout,
        xaxis: { ...BASE_LAYOUT.xaxis, ...(layout.xaxis || {}) },
        yaxis: { ...BASE_LAYOUT.yaxis, ...(layout.yaxis || {}) },
        height,
        autosize: true,
      }}
      config={{ displaylogo: false, responsive: true, modeBarButtonsToRemove: ["lasso2d", "select2d"], ...config }}
      style={{ width: "100%" }}
      useResizeHandler
      onClick={onClick}
    />
  );
}
