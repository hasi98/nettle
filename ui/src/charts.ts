// SPDX-License-Identifier: GPL-3.0-or-later
import * as core from "echarts/core";
import { LineChart, BarChart } from "echarts/charts";
import { GridComponent, TooltipComponent, DataZoomComponent, LegendComponent, MarkPointComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";

core.use([LineChart, BarChart, GridComponent, TooltipComponent, DataZoomComponent, LegendComponent, MarkPointComponent, CanvasRenderer]);
export * from "echarts/core";
