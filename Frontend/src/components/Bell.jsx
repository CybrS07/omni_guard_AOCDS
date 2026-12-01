import { Indicator, Popover } from '@mantine/core'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { usePoll } from '../api.js'
import { timeAgo } from '../format.js'
import Icon from './Icon.jsx'

/** Where a notification belongs: the page (and tab) that shows what it is about. */
export function placeOf(a) {
  if (a.category === 'registry') return a.title.startsWith('Restore point') ? '/registry?tab=points' : '/registry?tab=changes'
  if (a.category === 'network') return '/ports'
  if (a.category === 'downloads') return '/downloads'
  if (a.category === 'firewall') return '/firewall'
  if (a.category === 'schedules' || a.category === 'resource') return '/system'
  return '/logs'
}

const NAME = { network: 'Traffic', registry: 'Registry', downloads: 'Downloads', firewall: 'Firewall', resource: 'System', schedules: 'Schedules', command: 'Commands' }
const KEY = 'bell-seen'
const seenId = () => { try { return Number(localStorage.getItem(KEY)) || 0 } catch { return 0 } }

/** The bell: every notification the agent raised (traffic, registry, restore points ...), newest first. Click one to open where it belongs. */
export default function Bell() {
  const nav = useNavigate()
  const { data } = usePoll('/alerts', 3000)
  const [open, setOpen] = useState(false)
  const [seen, setSeen] = useState(seenId)
  const list = (data?.alerts || []).slice(0, 40)
  const top = list[0]?.id || 0
  const unread = list.filter((a) => a.id > seen).length

  useEffect(() => {
    if (open && top > seen) { setSeen(top); try { localStorage.setItem(KEY, String(top)) } catch { /* ignore */ } }
  }, [open, top, seen])

  return (
    <Popover opened={open} onChange={setOpen} position="right-start" width={360} shadow="sm" withArrow>
      <Popover.Target>
        <button className="bell" onClick={() => setOpen((o) => !o)} aria-label={`Notifications, ${unread} new`}>
          <Indicator label={unread > 9 ? '9+' : unread} disabled={!unread} size={16} color="red" offset={2}>
            <Icon name="bell" size={22} />
          </Indicator>
        </button>
      </Popover.Target>
      <Popover.Dropdown p={0}>
        <div className="bell-list">
          {list.length === 0 && <div className="hint" style={{ padding: 14 }}>No notifications yet.</div>}
          {list.map((a) => (
            <button key={a.id} className="bell-item" onClick={() => { setOpen(false); nav(placeOf(a)) }}>
              <span className={`dot ${a.severity}`} />
              <span>
                <b>{a.title}</b>
                <span className="hint">{NAME[a.category] || a.category} · {timeAgo(a.ts)}</span>
                <span className="hint">{a.detail.split('\n')[0].slice(0, 110)}</span>
              </span>
            </button>
          ))}
        </div>
      </Popover.Dropdown>
    </Popover>
  )
}
