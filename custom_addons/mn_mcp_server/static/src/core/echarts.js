/** @odoo-module **/
/**
 * ECharts for the mn_mcp_server Home and cockpits (pattern of mn_bullion / mn_port).
 *
 * * The library (static/lib/echarts, Apache 2.0) is NOT in any bundle: `loadECharts()` pulls it in once per session.
 * * `useEChart(optionFn, deps)` binds one instance to the div carrying `t-ref="this.<name>"`: resize via
 *   ResizeObserver, re-init when the element changes, dispose on unmount.
 * * Colours: ECharts draws on a canvas and cannot read `var(--x)`, so `boardTokens(el)` resolves the custom
 *   properties of the nearest `.o_mcp_shell` (core/_tokens.scss) each time an option is built.
 */
import { onWillUnmount, signal, useLayoutEffect } from "@odoo/owl";
import { loadJS } from "@web/core/assets";

const ECHARTS_URL = "/mn_mcp_server/static/lib/echarts/echarts.min.js";

export async function loadECharts() {
    if (typeof window.echarts === "undefined") {
        await loadJS(ECHARTS_URL);
    }
    return window.echarts;
}

/** The board colours around `el` (custom properties of static/src/core/_tokens.scss). */
export function boardTokens(el) {
    const shell = el && el.closest ? el.closest(".o_mcp_shell") : null;
    const style = window.getComputedStyle(shell || document.documentElement);
    const pick = (name, other) => (style.getPropertyValue(name) || "").trim() || other;
    return {
        text: pick("--mcp-text", "currentColor"),
        muted: pick("--mcp-muted", "gray"),
        line: pick("--mcp-line", "gray"),
        surface: pick("--mcp-surface", "black"),
        raised: pick("--mcp-raised", "black"),
        ember: pick("--mcp-ember", "orange"),
        good: pick("--mcp-good", "green"),
        warn: pick("--mcp-warn", "gold"),
        bad: pick("--mcp-bad", "red"),
        info: pick("--mcp-info", "steelblue"),
    };
}

/** rgba() of a hex colour (charts need real colours, never CSS variables). */
export function fade(colour, alpha) {
    if (!colour || colour[0] !== "#") {
        return colour;
    }
    const hex = colour.length === 4 ? colour.slice(1).split("").map((c) => c + c).join("") : colour.slice(1, 7);
    const n = parseInt(hex, 16);
    return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

/** Calls (ember bars) + errors (bad line) over time: the timeline of Home and the Live Monitor. */
export function timelineOption(labels, calls, errors, t, words = {}) {
    if (!labels || !labels.length) {
        return null;
    }
    return {
        backgroundColor: "transparent",
        textStyle: { fontFamily: "inherit", color: t.text },
        animationDuration: 600,
        tooltip: { trigger: "axis", backgroundColor: t.raised, borderColor: t.line, textStyle: { color: t.text } },
        legend: { data: [words.calls || "Calls", words.errors || "Errors"], right: 0, top: 0,
            textStyle: { color: t.muted } },
        grid: { left: 6, right: 10, top: 30, bottom: 4, containLabel: true },
        xAxis: { type: "category", data: labels, axisLine: { lineStyle: { color: t.line } },
            axisLabel: { color: t.muted, fontSize: 11, hideOverlap: true }, axisTick: { show: false } },
        yAxis: { type: "value", minInterval: 1, axisLabel: { color: t.muted, fontSize: 11 },
            splitLine: { lineStyle: { color: fade(t.line, 0.6) || t.line, type: "dashed" } } },
        series: [
            { name: words.calls || "Calls", type: "bar", data: calls, barMaxWidth: 18,
                itemStyle: { color: t.ember, borderRadius: [3, 3, 0, 0] } },
            { name: words.errors || "Errors", type: "line", data: errors, smooth: true, symbol: "none",
                itemStyle: { color: t.bad }, lineStyle: { color: t.bad, width: 2 }, areaStyle: { color: fade(t.bad, 0.12) || undefined } },
        ],
    };
}

/** One series of bars, each bar coloured by its tone (neutral = ember, good, warn, bad). */
export function barOption(labels, values, t, tones = [], name = "") {
    if (!labels || !labels.length) {
        return null;
    }
    const colour = (i) => ({ good: t.good, warn: t.warn, bad: t.bad }[tones[i]] || t.ember);
    return {
        backgroundColor: "transparent",
        textStyle: { fontFamily: "inherit", color: t.text },
        animationDuration: 600,
        tooltip: { trigger: "axis", backgroundColor: t.raised, borderColor: t.line, textStyle: { color: t.text } },
        grid: { left: 6, right: 10, top: 12, bottom: 4, containLabel: true },
        xAxis: { type: "category", data: labels, axisLine: { lineStyle: { color: t.line } },
            axisLabel: { color: t.muted, fontSize: 11, hideOverlap: true }, axisTick: { show: false } },
        yAxis: { type: "value", minInterval: 1, axisLabel: { color: t.muted, fontSize: 11 },
            splitLine: { lineStyle: { color: fade(t.line, 0.6) || t.line, type: "dashed" } } },
        series: [{ name, type: "bar", barMaxWidth: 28,
            data: values.map((v, i) => ({ value: v, itemStyle: { color: colour(i), borderRadius: [3, 3, 0, 0] } })) }],
    };
}

export function useEChart(optionFn, deps = () => []) {
    const container = signal.ref();
    let chart = null;
    let observer = null;

    function dispose() {
        if (observer) {
            observer.disconnect();
            observer = null;
        }
        if (chart) {
            chart.dispose();
            chart = null;
        }
    }

    useLayoutEffect(
        () => {
            const element = container();
            if (!element || typeof window.echarts === "undefined") {
                dispose();
                return;
            }
            let option = null;
            try {
                option = optionFn(boardTokens(element));
            } catch (error) {
                console.warn("mn_mcp_server chart", error);
            }
            if (!option) {
                dispose();
                return;
            }
            if (chart && chart.getDom() !== element) {
                dispose();
            }
            if (!chart) {
                chart = window.echarts.init(element, null, { renderer: "canvas" });
                observer = new ResizeObserver(() => chart && chart.resize());
                observer.observe(element);
            }
            chart.setOption(option, { notMerge: true, lazyUpdate: true });
        },
        () => deps()
    );
    onWillUnmount(dispose);
    return container;
}
