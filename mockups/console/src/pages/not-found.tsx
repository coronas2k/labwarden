import { Link } from "react-router"
import { Button } from "@/components/ui/button"
import { Workspace } from "@/components/parts"

export const NotFoundPage = () => (
  <Workspace bodyClass="grid place-items-center p-8">
    <div className="text-center"><h1 className="text-lg">There is no page here</h1><p className="mt-1 mb-4 text-muted-foreground">The address may be old or mistyped.</p><Button asChild><Link to="/">Go to Patch</Link></Button></div>
  </Workspace>
)
