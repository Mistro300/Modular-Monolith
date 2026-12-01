'use client';

import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';

export function EChartBox({
  option,
  height = 260,
  printSafe = false,
}: {
  option: echarts.EChartsOption;
  height?: number;
  printSafe?: boolean;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const instanceRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const chart = echarts.init(el, undefined, { renderer: 'svg' });
    instanceRef.current = chart;

    const isPrint =
      printSafe ||
      (typeof window !== 'undefined' && window.matchMedia?.('print').matches);

    chart.setOption({
      ...option,
      animation: !isPrint,
    });

    const handleResize = () => chart.resize();
    window.addEventListener('resize', handleResize);

    return () => {
      window.removeEventListener('resize', handleResize);
      chart.dispose();
      instanceRef.current = null;
    };
  }, [option, printSafe]);

  return <div ref={containerRef} style={{ width: '100%', height }} />;
}
