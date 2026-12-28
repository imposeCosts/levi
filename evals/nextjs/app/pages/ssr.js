export const getServerSideProps = async ({ query }) => ({ props: { q: query.q ?? "", at: Date.now() } });
export default function Ssr({ q }) { return <p>ssr-{q}</p>; }
