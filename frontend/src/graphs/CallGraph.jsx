import { useEffect, useRef } from 'react'
import cytoscape from 'cytoscape'

export const CAT_COLOR = { process: '#60a5fa', file: '#34d399', registry: '#fbbf24', memory: '#a78bfa', network: '#22d3ee', crypto: '#f472b6', evasion: '#fb923c', system: '#94a3b8' }

// filter: { categories:Set|null, onlySuspicious:boolean }
export default function CallGraph({ graph, filter, onSelect, height = 520 }) {
  const box = useRef(), cy = useRef()
  useEffect(() => {
    const els = [
      ...graph.nodes.map(n => ({ data: { ...n } })),
      ...graph.edges.map((e, i) => ({ data: { id: 'e' + i, source: e.source, target: e.target, weight: e.weight } })),
    ]
    cy.current = cytoscape({
      container: box.current, elements: els, minZoom: .2, maxZoom: 3,
      style: [
        { selector: 'node', style: { label: 'data(label)', color: '#e2e8f0', 'font-size': 9, 'text-valign': 'bottom', 'text-margin-y': 4,
            'background-color': n => CAT_COLOR[n.data('category')] || '#94a3b8', width: n => 16 + Math.min(n.data('count'), 8) * 3, height: n => 16 + Math.min(n.data('count'), 8) * 3 } },
        { selector: 'node[?suspicious]', style: { 'border-width': 3, 'border-color': '#ef4444', 'underlay-color': '#ef4444', 'underlay-opacity': .35, 'underlay-padding': 6 } },
        { selector: 'edge', style: { width: e => 1 + Math.min(e.data('weight'), 6), 'line-color': '#475569', 'target-arrow-color': '#64748b', 'target-arrow-shape': 'triangle', 'curve-style': 'bezier', opacity: .8 } },
        { selector: ':selected', style: { 'border-width': 4, 'border-color': '#fff' } },
      ],
      layout: { name: 'cose', animate: false, nodeRepulsion: 9000, idealEdgeLength: 90 },
    })
    cy.current.on('tap', 'node', e => onSelect?.(e.target.data()))
    cy.current.on('tap', e => { if (e.target === cy.current) onSelect?.(null) })
    return () => cy.current.destroy()
  }, [graph])
  useEffect(() => {
    if (!cy.current) return
    cy.current.nodes().forEach(n => {
      const ok = (!filter?.categories || filter.categories.has(n.data('category'))) && (!filter?.onlySuspicious || n.data('suspicious'))
      n.style('display', ok ? 'element' : 'none')
    })
  }, [filter, graph])
  return <div ref={box} style={{ height, borderRadius: 12, background: 'rgba(2,6,23,.6)' }} />
}
