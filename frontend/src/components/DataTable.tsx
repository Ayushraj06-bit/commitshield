import { motion } from "framer-motion";
import { ChevronLeft, ChevronRight } from "lucide-react";
import type { ReactNode } from "react";
import { staggerItem, staggerParent } from "../lib/motion";
import { Button, cx } from "./ui";

export interface Column<T> {
  header: string;
  cell: (row: T) => ReactNode;
  className?: string;
  /** Hide below this breakpoint to keep tables readable on phones. */
  hideBelow?: "sm" | "md" | "lg";
}

const HIDE = { sm: "hidden sm:table-cell", md: "hidden md:table-cell", lg: "hidden lg:table-cell" };

/**
 * Accessible table: rows stagger in, clickable rows are keyboard-activatable (Enter/Space), and an optional
 * pager handles server pagination.
 */
export function DataTable<T>({ columns, rows, rowKey, onRowClick, caption, page }:
  { columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string | number; onRowClick?: (row: T) => void;
    caption: string; page?: { page: number; pageSize: number; total: number; onPage: (page: number) => void } }) {
  const pages = page ? Math.max(1, Math.ceil(page.total / page.pageSize)) : 1;
  return (
    <div>
      {/* Focusable so keyboard users can scroll a table that is wider than a phone screen. */}
      <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={caption}>
        <table className="w-full min-w-[36rem] text-left text-sm">
          <caption className="sr-only">{caption}</caption>
          <thead>
            <tr className="border-b border-line text-xs uppercase tracking-wide text-muted">
              {columns.map((c) => (
                <th key={c.header} scope="col" className={cx("px-3 py-2.5 font-medium", c.hideBelow && HIDE[c.hideBelow], c.className)}>
                  {c.header}
                </th>
              ))}
            </tr>
          </thead>
          <motion.tbody variants={staggerParent} initial="initial" animate="animate" key={page?.page}>
            {rows.map((row) => (
              <motion.tr
                key={rowKey(row)}
                variants={staggerItem}
                tabIndex={onRowClick ? 0 : undefined}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                onKeyDown={onRowClick ? (e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onRowClick(row);
                  }
                } : undefined}
                className={cx("border-b border-line/70 last:border-0", onRowClick && "cursor-pointer hover:bg-raised focus-visible:bg-raised")}
              >
                {columns.map((c) => (
                  <td key={c.header} className={cx("px-3 py-3 align-middle", c.hideBelow && HIDE[c.hideBelow], c.className)}>
                    {c.cell(row)}
                  </td>
                ))}
              </motion.tr>
            ))}
          </motion.tbody>
        </table>
      </div>
      {page && pages > 1 && (
        <nav className="mt-4 flex items-center justify-between text-sm text-muted" aria-label="Pagination">
          <span>
            {(page.page - 1) * page.pageSize + 1}–{Math.min(page.page * page.pageSize, page.total)} of {page.total}
          </span>
          <div className="flex gap-2">
            <Button variant="ghost" disabled={page.page <= 1} onClick={() => page.onPage(page.page - 1)}
                    icon={<ChevronLeft size={16} />} aria-label="Previous page" />
            <Button variant="ghost" disabled={page.page >= pages} onClick={() => page.onPage(page.page + 1)}
                    icon={<ChevronRight size={16} />} aria-label="Next page" />
          </div>
        </nav>
      )}
    </div>
  );
}
