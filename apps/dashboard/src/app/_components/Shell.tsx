import Link from "next/link";
import type { ReactNode } from "react";

import { signOut } from "@/actions/session";
import { paths } from "@/lib/paths";
import type { Membership } from "@/server/store";

const ROLE_NAMES = { owner: "주인", admin: "관리자", member: "멤버" } as const;

export const roleName = (role: keyof typeof ROLE_NAMES): string => ROLE_NAMES[role];

/** 지금 연 화면. 사이드바가 그 줄을 밝힌다. */
export type ShellPage = "new" | "keys" | "team";

const ITEM = "flex items-center gap-2.5 rounded-md px-2 py-1.5 text-neutral-700 hover:bg-neutral-200/70 aria-[current=page]:bg-neutral-200 aria-[current=page]:font-medium dark:text-neutral-300 dark:hover:bg-neutral-800/70 dark:aria-[current=page]:bg-neutral-800";

function Icon({ d }: { d: string })
{
    return (
        <svg viewBox="0 0 24 24" aria-hidden="true" className="size-4 shrink-0 fill-none stroke-current stroke-[1.8] [stroke-linecap:round] [stroke-linejoin:round]">
            <path d={d} />
        </svg>
    );
}

const ICONS = {
    plus: "M12 5v14M5 12h14",
    key: "M10.7 12.3 21 2M18 5l3 3M15 8l2.5 2.5M7.5 20a4.5 4.5 0 1 1 0-9 4.5 4.5 0 0 1 0 9",
    team: "M16 19v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1M9.5 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6M21 19v-1a4 4 0 0 0-3-3.87M15.5 4.13a3 3 0 0 1 0 5.74",
};

const current = (on: boolean): "page" | undefined => (on ? "page" : undefined);

/** 로그인한 화면의 틀. 왼쪽 사이드바에서 팩토리를 고르고 키와 팀원 사이를 오간다. */
export function Shell({ email, memberships, current: factory, page, children }: {
    email: string;
    memberships: readonly Membership[];
    current?: string;
    page?: ShellPage;
    children: ReactNode;
})
{
    return (
        <div className="flex min-h-dvh flex-col md:flex-row">
            <aside className="flex shrink-0 flex-col gap-5 border-b border-neutral-200 bg-neutral-100 px-2 py-3 text-sm md:sticky md:top-0 md:h-dvh md:w-60 md:border-b-0 md:border-r dark:border-neutral-800 dark:bg-neutral-900">
                <Link href={paths.home()} className="px-2 py-1 font-semibold">Orbital</Link>

                <nav aria-label="팩토리 메뉴" className="flex flex-col gap-0.5">
                    <Link href={paths.newFactory()} aria-current={current(page === "new")} className={ITEM}>
                        <Icon d={ICONS.plus} />새 팩토리
                    </Link>
                    {factory !== undefined && (
                        <>
                            <Link href={paths.keys(factory)} aria-current={current(page === "keys")} className={ITEM}>
                                <Icon d={ICONS.key} />API 키
                            </Link>
                            <Link href={paths.team(factory)} aria-current={current(page === "team")} className={ITEM}>
                                <Icon d={ICONS.team} />팀원
                            </Link>
                        </>
                    )}
                </nav>

                {memberships.length > 0 && (
                    <section className="flex flex-col gap-0.5">
                        <h2 className="px-2 pb-1 text-xs text-neutral-500">팩토리</h2>
                        <nav aria-label="팩토리" className="flex flex-col gap-0.5">
                            {memberships.map((one) => (
                                <Link
                                    key={one.factoryId}
                                    href={paths.keys(one.factoryId)}
                                    aria-current={current(one.factoryId === factory)}
                                    className={ITEM}
                                >
                                    <span aria-hidden="true" className="size-2 shrink-0 rounded-full bg-neutral-400" />
                                    <span className="truncate">{one.label === "" ? one.factoryId : one.label}</span>
                                </Link>
                            ))}
                        </nav>
                    </section>
                )}

                <form action={signOut} className="mt-auto flex items-center gap-2 border-t border-neutral-200 px-2 pt-3 dark:border-neutral-800">
                    <span aria-hidden="true" className="flex size-6 shrink-0 items-center justify-center rounded-full bg-neutral-300 text-xs font-medium uppercase dark:bg-neutral-700">
                        {email.slice(0, 1)}
                    </span>
                    <span className="min-w-0 flex-1 truncate text-neutral-600 dark:text-neutral-400">{email}</span>
                    <button className="shrink-0 text-xs text-neutral-500 hover:underline">로그아웃</button>
                </form>
            </aside>
            <main className="min-w-0 flex-1 px-4 py-6 md:px-10 md:py-8">
                <div className="mx-auto max-w-3xl">{children}</div>
            </main>
        </div>
    );
}
