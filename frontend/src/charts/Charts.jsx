import { useEffect, useRef } from 'react'
import { Chart, registerables } from 'chart.js'
Chart.register(...registerables)
Chart.defaults.color = '#94a3b8'
export const PALETTE = ['#22d3ee', '#60a5fa', '#a78bfa', '#f472b6', '#34d399', '#fbbf24', '#f87171', '#94a3b8']

export default function Cht({ type, data, height = 240, options = {} }) {
  const ref = useRef(), chart = useRef()
  useEffect(() => {
    const axes = type === 'doughnut' ? {} : { scales: { x: { grid: { color: 'rgba(148,163,184,.08)' } }, y: { beginAtZero: true, grid: { color: 'rgba(148,163,184,.08)' } } } }
    chart.current = new Chart(ref.current, { type, data, options: { responsive: true, maintainAspectRatio: false, ...axes, ...options } })
    return () => chart.current.destroy()
  }, [type, JSON.stringify(data)])
  return <div style={{ height }}><canvas ref={ref} /></div>
}
