import { redirect } from "next/navigation";
export default function Form() {
  async function go() {
    "use server";
    redirect("/done");
  }
  return <form action={go}><button>go</button></form>;
}
