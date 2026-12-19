import { buttonClassName } from '../components/buttonStyles.ts'
import { IconTile, SearchIcon } from '../components/Icons.tsx'
import { Link } from '../components/Link.tsx'
import { PageHeading } from '../components/PageHeading.tsx'

export function NotFoundPage() {
  return (
    <div className="mx-auto max-w-2xl">
      <IconTile size="lg">
        <SearchIcon className="size-6" />
      </IconTile>
      <p className="mt-5 text-sm font-semibold text-indigo-700">Error 404</p>
      <div className="mt-1">
        <PageHeading>Page not found</PageHeading>
      </div>
      <p className="mt-3 text-slate-600">The page you asked for doesn&apos;t exist.</p>
      <p className="mt-8">
        <Link to="/" className={buttonClassName('primary')}>
          Go to the start page
        </Link>
      </p>
    </div>
  )
}
